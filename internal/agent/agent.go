// Package agent provides the core agent loop.
package agent

import (
	"context"
	"fmt"
	"log"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/llm"
	"github.com/xalgord/xalgorix/v4/internal/safe"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"github.com/xalgord/xalgorix/v4/internal/tools"
	"github.com/xalgord/xalgorix/v4/internal/tools/agentmail"
	"github.com/xalgord/xalgorix/v4/internal/tools/agentsgraph"
	"github.com/xalgord/xalgorix/v4/internal/tools/browser"
	"github.com/xalgord/xalgorix/v4/internal/tools/fileedit"
	"github.com/xalgord/xalgorix/v4/internal/tools/finish"
	"github.com/xalgord/xalgorix/v4/internal/tools/httpclient"
	"github.com/xalgord/xalgorix/v4/internal/tools/notes"
	"github.com/xalgord/xalgorix/v4/internal/tools/pageagent"
	"github.com/xalgord/xalgorix/v4/internal/tools/proxy"
	"github.com/xalgord/xalgorix/v4/internal/tools/python"
	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
	skillstool "github.com/xalgord/xalgorix/v4/internal/tools/skills"
	"github.com/xalgord/xalgorix/v4/internal/tools/terminal"
	"github.com/xalgord/xalgorix/v4/internal/tools/vulnmatch"
	"github.com/xalgord/xalgorix/v4/internal/tools/websearch"
)

var thinkRegex = regexp.MustCompile(`(?s)<think>.*?</think>`)

// toolHardTimeout maps tool names to their per-invocation hard ceiling.
// Tools not in the map fall back to defaultToolHardTimeout (15 min).
var toolHardTimeout = map[string]time.Duration{
	"terminal_execute": 65 * time.Minute,
	"browser_action":   10 * time.Minute,
}

// defaultToolHardTimeout is the per-invocation hard ceiling applied to any
// tool not explicitly listed in toolHardTimeout.
const defaultToolHardTimeout = 15 * time.Minute

// maxTokenBudget is the default token budget for a single scan. When total
// tokens consumed by the LLM exceed this limit, the scan is automatically
// finished to prevent runaway token consumption on stuck scans.
// Override via XALGORIX_MAX_TOKEN_BUDGET env var (0 = unlimited).
const defaultMaxTokenBudget = 20_000_000

// hardTimeoutFor returns the configured hard-timeout ceiling for the given
// tool name, falling back to defaultToolHardTimeout when the tool is not
// listed in toolHardTimeout.
func (a *Agent) hardTimeoutFor(tool string) time.Duration {
	if t, ok := toolHardTimeout[tool]; ok {
		return t
	}
	return defaultToolHardTimeout
}

// Event represents an agent event (for UI updates).
type Event struct {
	Type        string // "thinking", "tool_call", "tool_result", "message", "error", "finished"
	Content     string
	ToolName    string
	ToolArgs    map[string]string
	ToolResult  tools.Result
	AgentID     string
	Timestamp   time.Time
	TotalTokens int
}

// toolExecResult holds the result of an async tool execution.
type toolExecResult struct {
	Result tools.Result
	Err    error
}

// Agent runs the LLM agent loop.
type Agent struct {
	ID                         string
	Name                       string
	cfg                        *config.Config
	client                     *llm.Client
	registry                   *tools.Registry
	scanCtx                    *scanctx.ScanContext // per-session state (vulns, notes, terminal, browser)
	messages                   []llm.Message
	msgMu                      sync.Mutex
	events                     chan Event
	maxIter                    int
	stopped                    atomic.Bool
	ctx                        context.Context
	cancel                     context.CancelFunc
	lastActivity               time.Time
	activityMu                 sync.Mutex
	scanStart                  time.Time // when Run() was called
	discoveryMode              bool      // When true, allow finish at any iteration (for Phase 1 enumeration)
	allowedPhases              []int     // selected methodology phases, empty means all
	reconMode                  string    // active or passive reconnaissance
	scanIntensity              string    // active or passive testing/scanning
	activityHosts              []string  // normalized target hosts used by passive policy
	passiveReconGuardActive    bool      // full scans with passive recon block direct access until passive evidence is collected
	passiveReconGuardDone      bool
	passiveReconPassiveLookups int
	passiveReconBlockedActive  int
	passiveReconSourceKeys     map[string]bool
	hooks                      *HookRegistry // extensible lifecycle hooks
	state                      *ScanState    // shared mutable scan state for hooks
	localGuard                 scopeguard.Config // operator's listener identity, consulted by shouldBlockForOutOfScope to detect Local_Or_Listener_Host references in Gated_Tool args

	// S3-1: Compact system prompt — switched in after recon completes
	// to reduce per-iteration context consumption by ~10KB.
	compactSystemPrompt string
	promptSwapped       bool // tracks whether we've already swapped to compact
	useCompactChecklist bool // controls which checklist buildSystemPrompt uses

	// S1-3: Tool result cache — avoids re-executing identical idempotent commands.
	// Stores results of read-only tools (nmap, httpx, subfinder, curl GET, etc.)
	// with a 30-minute TTL. Stateful/destructive tools bypass the cache.
	toolCache *ToolCache

	// S5-1: Findings digest tracking — snapshot of shared findings at the last
	// digest injection. Used to determine when new findings warrant another
	// digest injection into the conversation.
	lastFindingsSnapshot *scanctx.FindingsSnapshot
	findingsDigestIter   int // last iteration a digest was injected
}

// AgentOption configures optional behavior on a *Agent. The
// pattern lets callers (chiefly the per-scan code path in
// internal/web/server.go's runScanInstance) inject a pre-built
// llm.Client carrying a per-scan endpoint resolver, without
// reshuffling NewAgent's required-parameter signature.
//
// Validates: B1 (per-scan provider_profile resolver wiring).
type AgentOption func(*Agent)

// WithLLMClient swaps the default llm.NewClient(cfg) construction
// for a caller-supplied client. The web layer uses this to inject
// a client wrapped with llm.WithResolver(NewFixedResolver(ep)) so
// the operator's resolved provider_profile actually steers the
// scan's outbound traffic. nil resets to default behavior.
//
// Validates: B1 (per-scan provider_profile resolver wiring).
func WithLLMClient(c *llm.Client) AgentOption {
	return func(a *Agent) {
		if c != nil {
			a.client = c
		}
	}
}

// NewAgent creates a new agent.
// If sc is nil, a default ScanContext is used (CLI mode backward compatibility).
//
// localGuard carries the operator's listener identity (bind address +
// listener port) and is consulted by shouldBlockForOutOfScope to
// classify a Gated_Tool argument's host portion as a
// Local_Or_Listener_Host. Pass scopeguard.Config{BindAddr: "127.0.0.1",
// Port: 0} for callers that don't have a real listener (CLI / tests);
// the listener-port rule only fires when the test feeds a matching
// bind:port, so the default is safe.
//
// scOrOpts is a polymorphic tail used to keep the existing call
// sites compiling unchanged. Callers may pass:
//   - nothing (CLI default ScanContext, no options),
//   - a single *scanctx.ScanContext (existing web-server call site),
//   - one or more AgentOption (new B1 path), or
//   - a *scanctx.ScanContext followed by one or more AgentOption.
// Mixing both flavors keeps every old call site working while
// letting the per-scan resolver injection skip building a separate
// constructor.
func NewAgent(cfg *config.Config, name string, events chan Event, localGuard scopeguard.Config, scOrOpts ...any) *Agent {
	// Fix Python httpx interfering with ProjectDiscovery httpx
	fixHttpxConflict()

	// Resolve ScanContext — use provided or fall back to default.
	// Also collect any AgentOption values from the polymorphic
	// tail so callers can mix the legacy ScanContext-only call
	// shape with the new B1 option-bearing call shape without
	// either side knowing about the other.
	var sctx *scanctx.ScanContext
	var opts []AgentOption
	for _, v := range scOrOpts {
		switch t := v.(type) {
		case *scanctx.ScanContext:
			if t != nil {
				sctx = t
			}
		case AgentOption:
			if t != nil {
				opts = append(opts, t)
			}
		case nil:
			// tolerate explicit nils so callers passing a
			// (*scanctx.ScanContext)(nil) don't surprise
			// themselves
		default:
			// Unknown type — log once and skip rather than
			// panic. This branch is unreachable under
			// vet-clean callers, but keeps the function
			// robust against future drift.
			log.Printf("[agent] NewAgent: ignoring unsupported scOrOpts argument %T", v)
		}
	}
	if sctx == nil {
		sctx = scanctx.Default()
	}

	reg := tools.NewRegistry()
	reg.SetScanContextID(sctx.ID)

	terminal.Register(reg)
	fileedit.Register(reg)
	proxy.Register(reg)
	httpclient.Register(reg)
	browser.Register(reg)
	pageagent.Register(reg)
	// NOTE: playwright.Register removed — it registered the same "browser_action" name
	// and overwrote the enhanced rod browser with a weaker curl-based stub.
	notes.Register(reg)
	reporting.Register(reg)
	finish.Register(reg)
	python.Register(reg)
	websearch.Register(reg)
	agentmail.Register(reg)
	skillstool.Register(reg, cfg.SkillsDir)
	vulnmatch.Register(reg)

	hookReg := NewHookRegistry()
	RegisterDefaultHooks(hookReg)

	a := &Agent{
		ID:           fmt.Sprintf("agent_%d", time.Now().UnixNano()),
		Name:         name,
		cfg:          cfg,
		client:       llm.NewClient(cfg),
		registry:     reg,
		scanCtx:      sctx,
		events:       events,
		maxIter:      cfg.MaxIterations,
		ctx:          context.Background(),
		lastActivity: time.Now(),
		hooks:        hookReg,
		state:        NewScanState(),
		localGuard:   localGuard,
		toolCache:    NewToolCache(),
	}

	// Apply per-call AgentOption values (e.g. WithLLMClient). Options
	// run after the default client is constructed so a nil option
	// leaves the default in place; WithLLMClient overwrites it with
	// a caller-supplied client carrying a per-scan resolver.
	for _, opt := range opts {
		opt(a)
	}

	// Create cancellable context
	a.ctx, a.cancel = context.WithCancel(a.ctx)
	// Wire context to LLM client so cancel interrupts pending HTTP requests
	a.client.SetContext(a.ctx)

	agentsgraph.Register(reg, func(subName string, targets []string, task string) (string, error) {
		subEvents := make(chan Event, 256)
		// Sub-agents inherit the parent's localGuard rather than re-deriving
		// it. The listener identity is a per-process invariant — every
		// agent in the graph consults the same bind:port — so propagating
		// the parent's Config keeps the Local_Or_Listener_Host rule
		// uniform across the agent tree (Requirement 3.4).
		subAgent := NewAgent(cfg, subName, subEvents, a.localGuard, sctx)
		subAgent.SetPhaseRestrictions(a.allowedPhases)
		subAgent.SetActivityPolicy(a.reconMode, a.scanIntensity, a.activityHosts)
		if a.discoveryMode {
			subAgent.SetDiscoveryMode(true)
		}
		var results strings.Builder
		done := make(chan struct{})
		// Sub-agent event-forwarder is a long-lived streaming consumer.
		// Wrap with safe.Go so a panic during forwarding (e.g. on a
		// closed parent channel) is logged and counted instead of
		// taking down the parent agent. The inner `defer close(done)`
		// runs during fn's unwind even on panic, so the parent's
		// `<-done` rendezvous still completes.
		safe.Go("agent.subagent_stream", a.scanCtx.ID, func() {
			defer close(done)
			for evt := range subEvents {
				// Forward partial results to sub-agent state
				if evt.Type == "tool_result" && evt.ToolResult.Output != "" {
					partial := fmt.Sprintf("[%s] %s", evt.ToolName, truncStr(evt.ToolResult.Output, 200))
					results.WriteString(partial)
					results.WriteByte('\n')
					agentsgraph.AddPartialResult(subAgent.ID, partial)
				}
				if evt.Type == "finished" {
					results.WriteString("\nCompleted: ")
					results.WriteString(truncStr(evt.Content, 500))
					results.WriteString("\n")
				}
				// Also forward events to parent for UI visibility
				if a.events != nil {
					parentEvt := evt
					parentEvt.AgentID = subAgent.ID
					safeSend(a.events, parentEvt, 0)
				}
			}
		})
		subAgent.Run(targets, task)
		close(subEvents)
		<-done
		return results.String(), nil
	})

	return a
}

// SetDiscoveryMode configures the agent to skip minimum iteration checks on finish.
// Used for Phase 1 subdomain enumeration where we want the agent to exit immediately.
func (a *Agent) executeToolAsync(toolName string, toolArgs map[string]string) (result tools.Result, returnErr error) {
	defer safe.Recover("agent.tool_exec", a.scanCtx.ID, &returnErr)

	// Set up streaming callback for terminal commands
	var lastPartialOutput string
	a.scanCtx.Terminal.SetStreamCallback(func(partial string) {
		a.touchActivity()
		// Only emit if output changed
		if partial != lastPartialOutput {
			lastPartialOutput = partial
			// Trim to last 500 chars for the UI
			preview := partial
			if len(preview) > 500 {
				preview = "..." + preview[len(preview)-500:]
			}
			a.emit(Event{
				Type:    "message",
				Content: fmt.Sprintf("⏳ [%s] partial output:\n%s", toolName, preview),
			})
		}
	})
	defer a.scanCtx.Terminal.ClearStreamCallback()

	// Execute in goroutine with panic recovery.
	//
	// NOTE (Task 6.3): this goroutine is intentionally NOT wrapped with
	// safe.Go. The inner `defer recover()` here has bespoke behavior the
	// generic safe.Recover cannot replicate: on panic it must construct
	// a tools.Result{Error: "tool panicked: …"} and push it on resultCh
	// so the agent loop can surface a tool result (with the typed err)
	// to the LLM instead of bubbling the panic up. The enclosing
	// executeToolAsync function body is already wrapped by
	// `defer safe.Recover("agent.tool_exec", …)` (Task 6.2), which
	// catches any panic that escapes this defer (e.g. a panic in the
	// recover branch itself). Wrapping with safe.Go in addition would
	// duplicate counter increments and log lines without adding safety.
	resultCh := make(chan toolExecResult, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[ERROR] [PANIC] Tool '%s' panicked: %v\n%s", toolName, r, debug.Stack())
				panicErr, _ := r.(error)
				resultCh <- toolExecResult{
					Result: tools.Result{Error: fmt.Sprintf("tool panicked: %v", r)},
					Err:    fmt.Errorf("tool '%s' panicked: %w", toolName, panicErr),
				}
			}
		}()
		res, err := a.registry.Execute(toolName, toolArgs)
		resultCh <- toolExecResult{Result: res, Err: err}
	}()

	// Heartbeat loop while waiting for tool to complete
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()

	// Hard timeout safety net (P2.1): bound the tool invocation by the
	// per-tool ceiling plus a 30-second grace so even tools that ignore
	// their own ctx still terminate. We derive from a.ctx so parent
	// cancellation propagates as well.
	hardTimeoutDuration := a.hardTimeoutFor(toolName)
	tcCtx, tcCancel := context.WithTimeout(a.ctx, hardTimeoutDuration+30*time.Second)
	defer tcCancel()

	for {
		select {
		case res := <-resultCh:
			// Tool completed — update activity and return immediately
			a.touchActivity()
			return res.Result, res.Err

		case <-heartbeat.C:
			// Keep watchdog alive while tool is running
			a.touchActivity()

		case <-tcCtx.Done():
			// Distinguish hard-timeout from parent cancellation. When the
			// parent (a.ctx) is cancelled, tcCtx.Err() is context.Canceled;
			// when our own deadline elapses it is context.DeadlineExceeded.
			if tcCtx.Err() == context.DeadlineExceeded {
				a.emit(Event{Type: "error", Content: fmt.Sprintf("⛔ Tool '%s' timed out after %s. Force-returning to prevent infinite hang.", toolName, hardTimeoutDuration)})
				switch toolName {
				case "terminal_execute", "python_action":
					a.scanCtx.Terminal.KillAll()
				case "browser_action":
					browser.CleanupContext(a.scanCtx.ID)
				}
				return tools.Result{Error: fmt.Sprintf("[TIMEOUT exceeded %s]", hardTimeoutDuration)}, nil
			}
			// Parent cancelled (agent stopped).
			return tools.Result{Error: "Agent stopped during tool execution"}, fmt.Errorf("agent cancelled")
		}
	}
}

func (a *Agent) Run(targets []string, instruction string) {
	a.scanStart = time.Now()
	ratePolicy := EffectiveRequestRatePolicy(a.cfg, instruction)
	if a.scanCtx != nil {
		a.scanCtx.SetRequestRatePolicy(ratePolicy)
	}

	// Start watchdog
	stopWatchdog := a.startWatchdog()
	defer stopWatchdog()

	systemPrompt := a.buildSystemPrompt(targets, instruction, ratePolicy)
	a.messages = []llm.Message{
		{Role: "system", Content: systemPrompt},
	}

	// Pre-compute compact system prompt for post-recon phase (S3-1).
	// Built lazily by buildCompactSystemPrompt which swaps defaultChecklist
	// for compactChecklist.
	a.compactSystemPrompt = ""
	a.promptSwapped = false

	// S5-1: Initialize findings tracking for periodic digest injection.
	// The snapshot captures the initial state (empties for a fresh scan) so
	// the first digest only fires when genuinely new findings appear.
	if a.scanCtx != nil && a.scanCtx.Findings != nil {
		snap := a.scanCtx.Findings.Snapshot()
		a.lastFindingsSnapshot = &snap
	}
	a.findingsDigestIter = 0

	userMsg := a.buildInitialUserMessage(targets, instruction)
	a.messages = append(a.messages, llm.Message{Role: "user", Content: userMsg})

	// Initialize scan state for hooks (replaces 17+ local tracking variables)
	a.state = NewScanState()
	a.state.DiscoveryMode = a.discoveryMode
	a.state.AllowedPhases = append([]int(nil), a.allowedPhases...)
	a.state.ReconOnlyMode = isReconReportOnlyPhaseSelection(a.allowedPhases)
	if a.state.ReconOnlyMode {
		a.state.DiscoveryMode = true
	}
	// S2-3: Store targets and instruction so hookSkillPreloader can
	// analyze them at iteration 0 and suggest relevant skills before recon.
	a.state.Targets = append([]string(nil), targets...)
	a.state.Instruction = instruction
	a.resetPassiveReconGuardForRun()

	// Helper to get current token count
	tokenCount := func() int {
		_, _, total := a.client.GetTokens()
		return total
	}

	for iter := 0; (a.maxIter == 0 || iter < a.maxIter) && !a.stopped.Load() && (a.ctx == nil || a.ctx.Err() == nil); iter++ {
		// Reset activity watchdog on each iteration — IMMEDIATELY, no delay
		a.touchActivity()
		a.state.Iteration = iter

		// S1-6: Token budget enforcement — stop the scan when total tokens
		// consumed exceed the configured budget. This prevents runaway scans
		// that consume 30M+ tokens without finding vulnerabilities (e.g.
		// repeatedly hitting the same endpoint with Python scripts).
		if budget := a.cfg.MaxTokenBudget; budget > 0 {
			_, _, total := a.client.GetTokens()
			if total > budget {
				a.emit(Event{Type: "error", Content: fmt.Sprintf("⛔ Token budget exhausted: %d tokens consumed (budget: %d). Scan auto-stopping to prevent runaway consumption.", total, budget), TotalTokens: total})
				a.emit(Event{Type: "finished", Content: fmt.Sprintf("Token budget exhausted: %d / %d tokens", total, budget), TotalTokens: total})
				return
			}
		}

		// S3-1: After recon is done (ReconDone=true) and we're past
		// iteration 8, swap to compact system prompt to save ~10KB
		// per LLM call. This keeps the full checklist during the
		// critical recon phase and trims it during vuln testing.
		if !a.promptSwapped && iter >= 8 && a.state.ReconDone {
			a.useCompactChecklist = true
			compactPrompt := a.buildSystemPrompt(targets, instruction, ratePolicy)
			a.msgMu.Lock()
			if len(a.messages) > 0 && a.messages[0].Role == "system" {
				a.messages[0] = llm.Message{Role: "system", Content: compactPrompt}
			}
			a.msgMu.Unlock()
			a.promptSwapped = true
			a.emit(Event{Type: "message", Content: "📦 System prompt optimized to compact mode (~10KB context saved per iteration)", TotalTokens: tokenCount()})
		}

		if guardMsg := a.maybeCompletePassiveReconGuardAtIterationStart(iter); guardMsg != "" {
			a.msgMu.Lock()
			a.messages = append(a.messages, llm.Message{Role: "user", Content: guardMsg})
			a.msgMu.Unlock()
			a.emit(Event{Type: "message", Content: guardMsg, TotalTokens: tokenCount()})
		}

		if a.maxIter > 0 {
			a.emit(Event{Type: "thinking", Content: fmt.Sprintf("Iteration %d/%d", iter+1, a.maxIter), TotalTokens: tokenCount()})
		} else {
			a.emit(Event{Type: "thinking", Content: fmt.Sprintf("Iteration %d", iter+1), TotalTokens: tokenCount()})
		}

		// ── Hook: OnIterationStart ──
		iterResult := a.hooks.Fire(OnIterationStart, a.state, nil)
		if iterResult.Nudge != "" {
			a.msgMu.Lock()
			a.messages = append(a.messages, llm.Message{Role: "user", Content: iterResult.Nudge})
			a.msgMu.Unlock()
		}
		if iterResult.EmitMessage != "" {
			a.emit(Event{Type: "message", Content: iterResult.EmitMessage, TotalTokens: tokenCount()})
		}

		// S5-1/S5-2: Inject a findings digest every 10 iterations (or when 5+
		// new findings accumulate). Uses DigestSince() for a focused delta
		// digest (only new discoveries since last snapshot) when possible,
		// falling back to full Digest() for the periodic (every 10-iter)
		// refresh. This gives the LLM a consolidated view of the attack
		// surface without re-running commands, while minimizing token cost.
		if a.scanCtx != nil && a.scanCtx.Findings != nil && a.lastFindingsSnapshot != nil {
			newCount := a.scanCtx.Findings.NewSince(*a.lastFindingsSnapshot)
			shouldInject := (iter > 0 && iter%10 == 0) || (newCount >= 5 && iter-a.findingsDigestIter >= 3)
			if shouldInject && a.scanCtx.Findings.HasFindings() {
				// S5-2: Use delta digest for incremental injections,
				// full digest for the periodic 10-iteration refresh.
				var digest string
				isFullRefresh := iter > 0 && iter%10 == 0 && newCount < 5
				if isFullRefresh {
					// Periodic refresh: full digest to re-sync the LLM
					digest = a.scanCtx.Findings.Digest()
				} else {
					// Incremental: only show what's new
					digest = a.scanCtx.Findings.DigestSince(*a.lastFindingsSnapshot)
					// If nothing new but we triggered on the 10-iter schedule,
					// fall back to full digest
					if digest == "" && iter > 0 && iter%10 == 0 {
						digest = a.scanCtx.Findings.Digest()
					}
				}
				if digest != "" {
					var digestMsg string
					if isFullRefresh {
						digestMsg = fmt.Sprintf("📋 ACCUMULATED SCAN FINDINGS (full refresh):\n%s\nUse these findings to guide your next steps — no need to re-run tools for information already discovered.", digest)
					} else {
						digestMsg = fmt.Sprintf("📋 NEW SCAN FINDINGS (%d new since last update):\n%s\nUse these findings to guide your next steps — no need to re-run tools for information already discovered.", newCount, digest)
					}
					a.msgMu.Lock()
					a.messages = append(a.messages, llm.Message{Role: "user", Content: digestMsg})
					a.msgMu.Unlock()
					snap := a.scanCtx.Findings.Snapshot()
					a.lastFindingsSnapshot = &snap
					a.findingsDigestIter = iter
					a.emit(Event{Type: "message", Content: fmt.Sprintf("📋 Findings digest injected (%d new findings since last digest)", newCount), TotalTokens: tokenCount()})
				}
			}
		}

		// S4-1: Auto-inject completed sub-agent results. When sub-agents
		// finish asynchronously (via spawn_agent), their results are
		// collected and injected here so the LLM doesn't need to explicitly
		// poll with check_agent. This makes non-blocking delegation practical.
		//
		// S4-3: Extract findings from sub-agent results into the shared
		// Findings store so subsequent tools and digests benefit from
		// sub-agent discoveries. Include a structured findings summary in
		// the injection message when new discoveries are extracted.
		if completed := agentsgraph.CollectCompletedAgents(); len(completed) > 0 {
			var sb strings.Builder
			sb.WriteString("📨 SUB-AGENT RESULTS READY:\n\n")
			for _, ca := range completed {
				// S4-3: Extract findings before building the message
				if ca.Status == "completed" && a.scanCtx != nil && a.scanCtx.Findings != nil {
					ExtractFindings(a.scanCtx, "sub_agent", nil, ca.Result, "")
				}

				if ca.Status == "completed" {
					sb.WriteString(fmt.Sprintf("✅ Agent '%s' (%s) completed in %s\n", ca.Name, ca.ID, ca.Elapsed))
					result := ca.Result
					if len(result) > 3000 {
						result = result[:3000] + "\n... [truncated, use check_agent for full results]"
					}
					sb.WriteString(fmt.Sprintf("Task: %s\nResults:\n%s\n\n", truncStr(ca.Task, 150), result))
				} else {
					sb.WriteString(fmt.Sprintf("❌ Agent '%s' (%s) failed after %s: %s\n\n", ca.Name, ca.ID, ca.Elapsed, ca.Error))
				}
			}

			// S4-3/S5-2: Include delta findings summary if new discoveries were made
			if a.scanCtx != nil && a.scanCtx.Findings != nil && a.lastFindingsSnapshot != nil {
				newCount := a.scanCtx.Findings.NewSince(*a.lastFindingsSnapshot)
				if newCount > 0 {
					findingsSummary := a.scanCtx.Findings.DigestSince(*a.lastFindingsSnapshot)
					if findingsSummary != "" {
						sb.WriteString(fmt.Sprintf("📋 NEW DISCOVERIES EXTRACTED FROM SUB-AGENTS (%d new findings):\n%s\n",
							newCount, findingsSummary))
					}
					// Update snapshot so the regular digest cycle doesn't re-report these
					snap := a.scanCtx.Findings.Snapshot()
					a.lastFindingsSnapshot = &snap
					a.findingsDigestIter = iter
				}
			}

			sb.WriteString("These results were collected automatically. Use them to inform your next steps.")
			injectMsg := sb.String()
			a.msgMu.Lock()
			a.messages = append(a.messages, llm.Message{Role: "user", Content: injectMsg})
			a.msgMu.Unlock()
			a.emit(Event{Type: "message", Content: fmt.Sprintf("📨 Auto-injected %d completed sub-agent result(s)", len(completed)), TotalTokens: tokenCount()})
		}

		// Proactively prune before the LLM call when the accumulated
		// message buffer has grown past pruneThresholdBytes. This is the
		// pre-LLM pruning gate (Requirement 2.3 / Property P2.3) — it
		// supplements the existing post-iteration prune at the end of
		// the loop and the context-overflow recovery branch below, so
		// the serialized buffer is bounded before every outbound call,
		// not only after a 413 from the provider.
		if a.shouldPruneBeforeLLM() {
			a.pruneMessages()
		}

		// S3-2: Use streaming LLM response for real-time output.
		// ChatStreamSync provides the same interface as Chat() but
		// streams partial output to the UI via the callback, reducing
		// time-to-first-tool-call by 40-60%.
		response, err := a.client.ChatStreamSync(a.messages, func(delta string) {
			a.emit(Event{Type: "thinking", Content: delta, TotalTokens: tokenCount()})
		})
		// Update activity after LLM response
		a.touchActivity()

		if err != nil {
			a.state.ConsecutiveErrors++
			errStr := err.Error()
			isContextOverflow := strings.Contains(errStr, "context window") ||
				strings.Contains(errStr, "context overflow") ||
				strings.Contains(errStr, "maximum context length") ||
				strings.Contains(errStr, "too many tokens") ||
				strings.Contains(errStr, "token limit")

			if isContextOverflow {
				// Context window overflow: force-prune messages so the next
				// attempt has a smaller payload. Don't count this as a
				// consecutive error — it's recoverable via pruning.
				a.emit(Event{Type: "error", Content: fmt.Sprintf("⚠️ Context window overflow — force-pruning message history (%d messages)", len(a.messages)), TotalTokens: tokenCount()})
				a.forcePruneMessages()
				a.state.ConsecutiveErrors-- // don't penalize for recoverable overflow
				if a.state.ConsecutiveErrors < 0 {
					a.state.ConsecutiveErrors = 0
				}
				continue
			}

			// S3-4: Adaptive rate-limit recovery — replaces the old fixed
			// 30-minute sleep with escalating backoff: 60s → 2min → 5min → 10min.
			// Uses Retry-After header if the server provided one. Resets on
			// successful recovery. Don't count toward consecutive errors.
			isRateLimited := strings.Contains(errStr, "rate limited") ||
				strings.Contains(errStr, "429") ||
				strings.Contains(errStr, "too many requests") ||
				strings.Contains(errStr, "Too Many Requests")
			if isRateLimited {
				a.state.ConsecutiveErrors-- // undo the increment above
				if a.state.ConsecutiveErrors < 0 {
					a.state.ConsecutiveErrors = 0
				}

				a.state.RateLimitCount++

				// Determine backoff duration
				var backoff time.Duration
				if ra := llm.ExtractRetryAfter(errStr); ra > 0 {
					backoff = ra
				} else {
					switch {
					case a.state.RateLimitCount >= 4:
						backoff = 10 * time.Minute
					case a.state.RateLimitCount >= 3:
						backoff = 5 * time.Minute
					case a.state.RateLimitCount >= 2:
						backoff = 2 * time.Minute
					default:
						backoff = 60 * time.Second
					}
				}
				if backoff > 10*time.Minute {
					backoff = 10 * time.Minute
				}

				hint := ""
				if a.state.RateLimitCount >= 5 {
					hint = " — consider reducing scan scope or checking API quota"
				}

				a.emit(Event{Type: "error", Content: fmt.Sprintf("⏳ Rate limited by LLM provider (attempt %d) — waiting %s before retrying (will NOT skip this target)%s", a.state.RateLimitCount, backoff.Round(time.Second), hint), TotalTokens: tokenCount()})

				// Sleep in 10-second chunks for responsive cancellation
				waited := time.Duration(0)
				for waited < backoff {
					if a.stopped.Load() || (a.ctx != nil && a.ctx.Err() != nil) {
						break
					}
					chunk := 10 * time.Second
					if remaining := backoff - waited; remaining < chunk {
						chunk = remaining
					}
					time.Sleep(chunk)
					waited += chunk
				}
				a.touchActivity() // keep watchdog alive during long wait
				continue
			}

			a.emit(Event{Type: "error", Content: fmt.Sprintf("LLM error (attempt %d/25): %s", a.state.ConsecutiveErrors, errStr), TotalTokens: tokenCount()})
			if a.state.ConsecutiveErrors >= 25 {
				a.emit(Event{Type: "error", Content: fmt.Sprintf("⛔ Agent stopped: LLM failed %d consecutive times. Last error: %s", a.state.ConsecutiveErrors, errStr), TotalTokens: tokenCount()})
				a.emit(Event{Type: "finished", Content: fmt.Sprintf("Agent stopped: LLM failed %d consecutive times. Last error: %s", a.state.ConsecutiveErrors, errStr), TotalTokens: tokenCount()})
				return
			}
			// Exponential backoff: 10s, 20s, 30s... capped at 120s
			// Long-running wildcard scans need more tolerance for transient API issues
			backoff := time.Duration(a.state.ConsecutiveErrors*10) * time.Second
			if backoff > 120*time.Second {
				backoff = 120 * time.Second
			}
			time.Sleep(backoff)
			continue
		}
		// ConsecutiveErrors reset is handled by OnHealthyResponse hook below

		// ── Hook: OnEmptyResponse ──
		if response == "" {
			emptyResult := a.hooks.Fire(OnEmptyResponse, a.state, nil)
			a.emit(Event{Type: "message", Content: fmt.Sprintf("⚠️ LLM returned empty response (%d/12)", a.state.EmptyResponseCount), TotalTokens: tokenCount()})
			if emptyResult.ForceSkip {
				a.emit(Event{Type: "error", Content: emptyResult.EmitMessage, TotalTokens: tokenCount()})
				a.emit(Event{Type: "finished", Content: "Agent stopped: LLM returned too many empty responses", TotalTokens: tokenCount()})
				return
			}
			if emptyResult.Nudge != "" {
				a.msgMu.Lock()
				a.messages = append(a.messages, llm.Message{Role: "user", Content: emptyResult.Nudge})
				a.msgMu.Unlock()
			}
			continue
		}
		// EmptyResponseCount reset is handled by OnHealthyResponse hook below

		// Strip <think>...</think> blocks for parsing
		responseClean := stripThink(response)

		// Show the LLM's text
		cleanText := llm.CleanContent(responseClean)
		cleanText = strings.TrimSpace(cleanText)
		if cleanText != "" {
			a.emit(Event{Type: "message", Content: cleanText, TotalTokens: tokenCount()})
		}

		a.msgMu.Lock()
		a.messages = append(a.messages, llm.Message{Role: "assistant", Content: response})
		a.msgMu.Unlock()

		toolCalls := llm.ParseToolCalls(responseClean)

		// ── Hook: OnNoToolResponse ──
		if len(toolCalls) == 0 {
			noToolResult := a.hooks.Fire(OnNoToolResponse, a.state, nil)
			if noToolResult.ForceSkip {
				a.emit(Event{Type: "error", Content: noToolResult.EmitMessage, TotalTokens: tokenCount()})
				a.emit(Event{Type: "finished", Content: "Agent stopped: LLM refused to call tools after 15 attempts", TotalTokens: tokenCount()})
				return
			}
			if noToolResult.Nudge != "" {
				a.msgMu.Lock()
				a.messages = append(a.messages, llm.Message{Role: "user", Content: noToolResult.Nudge})
				a.msgMu.Unlock()
			}
			continue
		}
		// Non-empty response with tool calls = healthy. Reset all error counters.
		a.hooks.Fire(OnHealthyResponse, a.state, nil)

		// S1-2: Execute tool calls in parallel when safe.
		// Replaces the previous sequential `for _, tc := range toolCalls` loop.
		// Parallel-safe tools (terminal_execute, web_search, httpclient, etc.)
		// run concurrently; stateful tools run sequentially.
		shouldReturn := a.executeToolCallsBatch(toolCalls, tokenCount)
		if shouldReturn {
			return
		}

		// Prune message history to prevent context window overflow
		a.pruneMessages()
		// ZERO DELAY — immediately proceed to next iteration
	}

	a.emit(Event{Type: "finished", Content: "Agent reached maximum iterations", TotalTokens: tokenCount()})
}

// Stop signals the agent to stop and kills all running processes.
func (a *Agent) Stop() {
	a.stopped.Store(true)

	if a.cancel != nil {
		a.cancel()
	}

	// NOTE: Do NOT call terminal.KillAllProcesses() or browser.CleanupBrowser()
	// here — those are GLOBAL operations that kill processes across ALL instances.
	// Per-instance cleanup is handled by sctx.Close() in sess.cleanup().
	// The handleStop handler calls terminal.KillAllProcesses() directly for
	// user-initiated "Stop All" operations.
}

// SendMessage allows sending additional messages to the agent during a scan.
// The message is injected into the conversation history and will be processed
// on the agent's next iteration. This avoids concurrent LLM calls which would
// corrupt the conversation history.
func (a *Agent) SendMessage(message string) (string, error) {
	if a.stopped.Load() {
		return "", fmt.Errorf("agent is not running")
	}

	a.msgMu.Lock()
	a.messages = append(a.messages, llm.Message{
		Role:    "user",
		Content: "[USER MESSAGE DURING SCAN]: " + message,
	})
	a.msgMu.Unlock()

	// Emit as a visible event so it appears in the feed
	a.emit(Event{Type: "message", Content: fmt.Sprintf("📨 User message received: %s", message)})

	return "Message received and will be processed on the next iteration.", nil
}

// formatToolResult formats tool execution results with helpful suggestions

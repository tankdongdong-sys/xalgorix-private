// Package agent — parallel_tools.go
// S1-2: Parallel tool execution.
//
// When the LLM returns multiple tool calls in a single response, parallel-safe
// tools (terminal_execute, web_search, httpclient, vuln_match, read_skill) are
// executed concurrently instead of sequentially. Stateful tools (browser_action,
// create_agent, finish, add_note, etc.) remain sequential.
//
// The execution model is three-phase:
//   Phase A (sequential): Pre-checks — command normalization, activity policy,
//     phase restriction, scope guard, OnToolCall/OnStuckCheck hooks. These
//     mutate shared ScanState and must run one at a time.
//   Phase B (parallel): Actual tool execution via executeToolAsync. Parallel-safe
//     tools run concurrently (max 3); sequential tools run one at a time.
//   Phase C (sequential): Post-processing — findings extraction, cache store,
//     OnToolResult hooks, finish check, message append. Runs in original tool
//     call order to preserve conversation coherence.
package agent

import (
	"fmt"
	"strings"
	"sync"

	"github.com/xalgord/xalgorix/v4/internal/llm"
	"github.com/xalgord/xalgorix/v4/internal/tools"
	"github.com/xalgord/xalgorix/v4/internal/tools/browser"
	"github.com/xalgord/xalgorix/v4/internal/tools/terminal"
)

// maxParallelTools is the maximum number of tools executed concurrently.
// Set to 3 to match maxConcurrentAgents and avoid overwhelming the target.
const maxParallelTools = 3

// parallelSafeTools defines which tools can run concurrently without
// corrupting shared state. Tools not in this map run sequentially.
var parallelSafeTools = map[string]bool{
	"terminal_execute": true,
	"web_search":       true,
	"httpclient":       true,
	"vuln_match":       true,
	"read_skill":       true,
}

// execItem pairs a tool call with its original index in the toolCalls slice.
type execItem struct {
	index int
	tc    llm.ToolCall
}

// preparedCall holds the result of Phase A pre-checks for a single tool call.
type preparedCall struct {
	index     int          // original position in toolCalls slice
	tc        llm.ToolCall // the tool call
	blocked   bool         // blocked by a guard (activity/phase/scope)
	blockMsg  string       // block reason message
	skipped   bool         // force-skipped by stuck check
	cached    bool         // cache hit — result already available
	cachedRes tools.Result // cached result (when cached=true)
	isFinish  bool         // this is a finish call
	execRes   tools.Result // execution result (filled in Phase B)
	execErr   error        // execution error (filled in Phase B)
	done      bool         // execution completed
}

// executeToolCallsBatch processes all tool calls from a single LLM response.
// Returns true if the agent should return from Run() (finish was called).
//
// The method replaces the previous sequential `for _, tc := range toolCalls`
// loop with a three-phase parallel execution model.
func (a *Agent) executeToolCallsBatch(toolCalls []llm.ToolCall, tokenCount func() int) bool {
	if len(toolCalls) == 0 {
		return false
	}

	// ── Phase A: Sequential pre-checks ──
	prepared := make([]preparedCall, len(toolCalls))

	for i, tc := range toolCalls {
		pc := preparedCall{index: i, tc: tc}

		if a.stopped.Load() {
			pc.skipped = true
			prepared[i] = pc
			continue
		}

		// Command normalization for terminal_execute
		if tc.Name == "terminal_execute" {
			if command, ok := tc.Args["command"]; ok {
				contextID := ""
				if a.scanCtx != nil {
					contextID = a.scanCtx.ID
				}
				normalized, note := terminal.NormalizeCommandForRequestRatePolicy(contextID, command)
				if normalized != command {
					updatedArgs := make(map[string]string, len(tc.Args))
					for k, v := range tc.Args {
						updatedArgs[k] = v
					}
					updatedArgs["command"] = normalized
					tc.Args = updatedArgs
					pc.tc = tc
					if note != "" {
						a.emit(Event{Type: "message", Content: note, TotalTokens: tokenCount()})
					}
				}
			}
		}

		// S1-7: Pre-validate required parameters before execution.
		// This catches malformed LLM tool calls (missing required params) early
		// and returns a descriptive error to the LLM instead of triggering the
		// circuitBreaker in the registry.
		if tool, ok := a.registry.Get(tc.Name); ok {
			var missingParams []string
			for _, p := range tool.Parameters {
				if p.Required {
					if v, exists := tc.Args[p.Name]; !exists || strings.TrimSpace(v) == "" {
						missingParams = append(missingParams, p.Name)
					}
				}
			}
			if len(missingParams) > 0 {
				pc.blocked = true
				pc.blockMsg = fmt.Sprintf("⚠️ MISSING REQUIRED PARAMETER — tool '%s' requires parameter(s): %s. Check your tool call format and include all required parameters.", tc.Name, strings.Join(missingParams, ", "))
				prepared[i] = pc
				continue
			}
		}

		// Activity policy check
		if blocked, reason := a.shouldBlockForActivityPolicy(tc.Name, tc.Args); blocked {
			pc.blocked = true
			pc.blockMsg = "⛔ ACTIVITY POLICY BLOCKED TOOL — " + reason
			prepared[i] = pc
			continue
		}

		// Phase restriction check
		if blocked, reason := a.shouldBlockForPhaseRestriction(tc.Name, tc.Args); blocked {
			pc.blocked = true
			pc.blockMsg = "⛔ PHASE RESTRICTION BLOCKED TOOL — " + reason
			prepared[i] = pc
			continue
		}

		// Scope guard check
		if blocked, reason := a.shouldBlockForOutOfScope(tc.Name, tc.Args); blocked {
			pc.blocked = true
			pc.blockMsg = "⛔ OUT-OF-SCOPE TARGET BLOCKED — " + reason
			prepared[i] = pc
			continue
		}

		// Build toolArgs for hooks
		toolArgs := map[string]string{"tool_name": tc.Name}
		for k, v := range tc.Args {
			toolArgs[k] = v
		}

		// OnToolCall hook (work tracker + stuck tracker)
		a.hooks.Fire(OnToolCall, a.state, toolArgs)

		// OnStuckCheck hook
		stuckResult := a.hooks.Fire(OnStuckCheck, a.state, toolArgs)
		if stuckResult.EmitMessage != "" {
			a.emit(Event{Type: "error", Content: stuckResult.EmitMessage, TotalTokens: tokenCount()})
		}
		if stuckResult.Nudge != "" {
			a.msgMu.Lock()
			a.messages = append(a.messages, llm.Message{Role: "user", Content: stuckResult.Nudge})
			a.msgMu.Unlock()
		}
		if stuckResult.CleanupBrowser {
			browser.CleanupContext(a.scanCtx.ID)
		}
		if stuckResult.ForceSkip {
			pc.skipped = true
			prepared[i] = pc
			continue
		}

		// Check for finish — handle immediately
		if tc.Name == "finish" {
			pc.isFinish = true
			prepared[i] = pc
			continue
		}

		// S1-3: Cache check
		if a.toolCache != nil {
			if cached, hit := a.toolCache.Get(tc.Name, tc.Args); hit {
				pc.cached = true
				pc.cachedRes = cached
				prepared[i] = pc
				continue
			}
		}

		prepared[i] = pc
	}

	// ── Phase A.5: Emit tool_call events for all non-blocked, non-skipped calls ──
	for i := range prepared {
		pc := &prepared[i]
		if pc.blocked {
			a.emit(Event{Type: "tool_call", ToolName: pc.tc.Name, ToolArgs: pc.tc.Args})
			a.emit(Event{Type: "tool_result", ToolName: pc.tc.Name, ToolResult: tools.Result{Output: pc.blockMsg}, TotalTokens: tokenCount()})
			continue
		}
		if pc.skipped {
			continue
		}
		a.emit(Event{Type: "tool_call", ToolName: pc.tc.Name, ToolArgs: pc.tc.Args})
	}

	// ── Phase B: Execute tools ──
	// Collect indices of tools that need actual execution (not blocked, skipped, cached, or finish)
	var toExec []execItem
	for i := range prepared {
		pc := &prepared[i]
		if pc.blocked || pc.skipped || pc.cached || pc.isFinish {
			continue
		}
		toExec = append(toExec, execItem{index: i, tc: pc.tc})
	}

	// Check if all executable tools are parallel-safe
	allParallel := len(toExec) > 1
	for _, item := range toExec {
		if !parallelSafeTools[item.tc.Name] {
			allParallel = false
			break
		}
	}

	if allParallel && len(toExec) > 1 {
		// ── Parallel execution ──
		a.executeParallel(toExec, prepared, tokenCount)
	} else {
		// ── Sequential execution (fallback for mixed or single tool) ──
		for _, item := range toExec {
			if a.stopped.Load() {
				break
			}
			result, err := a.executeToolAsync(item.tc.Name, item.tc.Args)
			prepared[item.index].execRes = result
			prepared[item.index].execErr = err
			prepared[item.index].done = true
		}
	}

	// ── Phase C: Sequential post-processing in original order ──
	for i := range prepared {
		pc := &prepared[i]

		// Blocked tools — emit result and append message
		if pc.blocked {
			a.msgMu.Lock()
			a.messages = append(a.messages, llm.Message{Role: "user", Content: pc.blockMsg})
			a.msgMu.Unlock()
			continue
		}

		// Skipped tools — nothing to do
		if pc.skipped {
			continue
		}

		// Cached tools — emit result and append message
		if pc.cached {
			a.emit(Event{
				Type:        "tool_result",
				ToolName:    pc.tc.Name,
				ToolResult:  pc.cachedRes,
				TotalTokens: tokenCount(),
			})
			a.emit(Event{Type: "message", Content: "♻️ Tool cache HIT — returning cached result for identical command", TotalTokens: tokenCount()})
			resultMsg := formatToolResult(pc.tc.Name, pc.cachedRes)
			a.msgMu.Lock()
			a.messages = append(a.messages, llm.Message{Role: "user", Content: resultMsg})
			a.msgMu.Unlock()
			continue
		}

		// Finish tool — check gate and possibly return
		if pc.isFinish {
			result, _ := a.executeToolAsync(pc.tc.Name, pc.tc.Args)
			a.emit(Event{Type: "tool_result", ToolName: pc.tc.Name, ToolResult: result, TotalTokens: tokenCount()})
			finishResult := a.hooks.Fire(OnFinishAttempt, a.state, nil)
			if finishResult.Block {
				rejectMsg := fmt.Sprintf("⚠️ FINISH REJECTED — %s\n\nDO NOT call finish again until you have done more testing.\nContinue with the NEXT PHASE of testing NOW.", finishResult.BlockReason)
				a.emit(Event{Type: "tool_result", ToolName: "finish", ToolResult: tools.Result{Output: rejectMsg}, TotalTokens: tokenCount()})
				a.msgMu.Lock()
				a.messages = append(a.messages, llm.Message{Role: "user", Content: rejectMsg})
				a.msgMu.Unlock()
				continue
			}
			a.emit(Event{Type: "finished", Content: result.Output, TotalTokens: tokenCount()})
			return true // agent should return
		}

		// Executed tools — emit result, extract findings, cache, hooks, append message
		result := pc.execRes
		if pc.execErr != nil {
			result = tools.Result{Error: pc.execErr.Error()}
		}

		a.emit(Event{
			Type:        "tool_result",
			ToolName:    pc.tc.Name,
			ToolResult:  result,
			TotalTokens: tokenCount(),
		})

		// S5-1: Extract findings
		ExtractFindings(a.scanCtx, pc.tc.Name, pc.tc.Args, result.Output, result.Error)

		// S1-3: Cache store
		if a.toolCache != nil {
			a.toolCache.Put(pc.tc.Name, pc.tc.Args, result)
		}

		// OnToolResult hook (WAF detection, tech detection, skill tracking)
		resultArgs := map[string]string{
			"tool_name": pc.tc.Name,
			"output":    result.Output,
			"error":     result.Error,
		}
		// S2-2: Pass original tool args so hookSkillTracker can record the skill name.
		for k, v := range pc.tc.Args {
			if _, exists := resultArgs[k]; !exists {
				resultArgs[k] = v
			}
		}
		toolResultHook := a.hooks.Fire(OnToolResult, a.state, resultArgs)
		if toolResultHook.EmitMessage != "" {
			a.emit(Event{Type: "message", Content: toolResultHook.EmitMessage, TotalTokens: tokenCount()})
		}

		// Check for finish via metadata (e.g., reporting tool)
		if result.Metadata != nil && result.Metadata["finished"] == true {
			finishResult := a.hooks.Fire(OnFinishAttempt, a.state, nil)
			if finishResult.Block {
				rejectMsg := fmt.Sprintf("⚠️ FINISH REJECTED — %s\n\nDO NOT call finish again until you have done more testing.\nContinue with the NEXT PHASE of testing NOW.", finishResult.BlockReason)
				a.emit(Event{Type: "tool_result", ToolName: "finish", ToolResult: tools.Result{Output: rejectMsg}, TotalTokens: tokenCount()})
				a.msgMu.Lock()
				a.messages = append(a.messages, llm.Message{Role: "user", Content: rejectMsg})
				a.msgMu.Unlock()
				continue
			}
			a.emit(Event{Type: "finished", Content: result.Output, TotalTokens: tokenCount()})
			return true
		}

		resultMsg := formatToolResult(pc.tc.Name, result)
		a.msgMu.Lock()
		a.messages = append(a.messages, llm.Message{Role: "user", Content: resultMsg})
		a.msgMu.Unlock()
	}

	return false
}

// executeParallel runs a batch of parallel-safe tool calls concurrently.
// Results are stored back into the prepared slice at the correct index.
func (a *Agent) executeParallel(items []execItem, prepared []preparedCall, tokenCount func() int) {
	sem := make(chan struct{}, maxParallelTools)
	var wg sync.WaitGroup

	a.emit(Event{Type: "message", Content: fmt.Sprintf("⚡ Executing %d tools in parallel", len(items)), TotalTokens: tokenCount()})

	for _, item := range items {
		wg.Add(1)
		go func(idx int, tc llm.ToolCall) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			if a.stopped.Load() {
				prepared[idx].execRes = tools.Result{Error: "Agent stopped during tool execution"}
				prepared[idx].done = true
				return
			}

			result, err := a.executeToolAsync(tc.Name, tc.Args)
			prepared[idx].execRes = result
			prepared[idx].execErr = err
			prepared[idx].done = true
		}(item.index, item.tc)
	}

	wg.Wait()
}

// Package agent provides the core agent loop.
// hooks.go implements an extensible hooks system for agent lifecycle events.
// All behavioral policy (stuck detection, finish gating, work tracking, nudges)
// lives here rather than inline in the Run loop.
package agent

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/tools/agentsgraph"
)

// ── Hook Events ──────────────────────────────────────────────────────────────

const (
	OnToolCall        = "OnToolCall"        // Before every tool execution
	OnToolResult      = "OnToolResult"      // After every tool execution
	OnFinishAttempt   = "OnFinishAttempt"   // When agent calls finish
	OnStuckCheck      = "OnStuckCheck"      // After stuck-loop counter updates (every tool call)
	OnEmptyResponse   = "OnEmptyResponse"   // When LLM returns empty
	OnNoToolResponse  = "OnNoToolResponse"  // When LLM responds without tools
	OnIterationStart  = "OnIterationStart"  // At the start of each iteration
	OnContextPrune    = "OnContextPrune"    // After message history is pruned
	OnHealthyResponse = "OnHealthyResponse" // After a non-empty response with tool calls (resets error counters)
)

// ── Scan State ───────────────────────────────────────────────────────────────

// ScanState holds all mutable state that hooks can read and write.
// It replaces the loose local variables previously scattered in Run().
type ScanState struct {
	Iteration                  int
	TerminalCalls              int
	SkillsLoaded               int
	UniqueToolsUsed            map[string]bool
	ReconDone                  bool
	InjectionTested            bool
	DirBustingDone             bool
	AccessControlTested        bool
	ScannerUsed                bool
	FinishAttempts             int
	DiscoveryMode              bool
	ReconOnlyMode              bool
	AllowedPhases              []int
	PassiveReconGuardActive    bool
	PassiveReconPassiveLookups int
	PassiveReconBlockedActive  int

	// Stuck-loop detection
	StuckDomain         string
	StuckIterations     int
	ConsecutiveBrowser  int
	ConsecutiveSearch   int
	ConsecutivePython   int // consecutive python_action calls hitting the same domain
	LastPythonDomain    string
	ConsecutiveErrors  int
	EmptyResponseCount int
	NoToolCount        int

	// New enrichment hooks
	WAFDetected          bool
	DetectedTechs        map[string]bool // e.g. "php", "nodejs", "java"
	SkillSuggestionFired bool            // prevents hookAutoSkillSuggester final stage from firing more than once
	CVESuggestionFired   bool            // prevents hookCVESuggester from firing more than once

	// S2-1: Staged skill suggestion — fires progressively at iterations 5, 10, 15
	// to nudge the agent toward loading skills earlier, when tech data first
	// becomes available, rather than waiting until iteration 15.
	SkillSuggestionStage1Fired bool // iteration 5: initial informational nudge
	SkillSuggestionStage2Fired bool // iteration 10: stronger reminder

	// S3-4: Adaptive rate-limit recovery — tracks consecutive 429 events
	// so the agent can escalate backoff (60s → 2min → 5min → 10min).
	RateLimitCount int

	// S2-2: Skill tracking — records which skills have been successfully
	// loaded by name, enabling per-skill suggestion filtering instead of
	// the blanket "SkillsLoaded > 0 → stop all suggestions" behavior.
	LoadedSkills []string // skill names that were successfully loaded

	// S4-2: Sub-agent task splitting & poll tracking — detects broad
	// task descriptions on create_agent/spawn_agent and reminds the
	// LLM to check on running sub-agents when it hasn't polled recently.
	SubAgentsSpawned     int  // total spawn_agent/create_agent calls
	SubAgentsPolled      int  // total check_agent/wait_agent calls
	SubAgentSplitNudged  bool // task-split nudge already fired once
	SubAgentPollNudgeIter int  // last iteration a poll nudge was fired (-1 = never)

	// S2-3: Skill preloading — stores the scan's target URLs and custom
	// instruction so hookSkillPreloader can analyze them at iteration 0
	// and suggest loading relevant skills BEFORE recon begins.
	Targets     []string
	Instruction string

	// S2-3: Skill preloader tracking
	SkillPreloadFired bool // ensures hookSkillPreloader fires only once

	// New tool integration: API & JS analysis tracking
	APITested      bool // kiterunner or manual API testing detected
	JSAnalysisDone bool // linkfinder/secretfinder or JS grep detected

	// Chinese domestic pentest tracking
	ChinaReconDone bool // fofa/hunter/quake/zoomeye search completed
}

// NewScanState creates a zero-value ScanState with initialized maps.
func NewScanState() *ScanState {
	return &ScanState{
		UniqueToolsUsed: make(map[string]bool),
		DetectedTechs:   make(map[string]bool),
	}
}

// ── Hook Result ──────────────────────────────────────────────────────────────

// HookResult is what hooks return to influence the agent loop.
// Multiple hooks fire per event; results are merged (first non-empty wins for strings,
// OR logic for bools).
type HookResult struct {
	Nudge          string // message to inject into conversation
	Block          bool   // prevent the action (e.g., block finish)
	BlockReason    string // why it was blocked
	ForceSkip      bool   // skip current tool call
	EmitMessage    string // emit to UI without injecting into conversation
	CleanupBrowser bool   // signal to force-close browser
}

// ── Hook Registry ────────────────────────────────────────────────────────────

// HookFn is the signature for all hook functions.
// args contains tool-specific data (tool name, tool args, tool output, etc.)
type HookFn func(state *ScanState, args map[string]string) HookResult

// HookRegistry maintains an ordered list of hooks per event.
type HookRegistry struct {
	hooks map[string][]HookFn
}

// NewHookRegistry creates an empty hook registry.
func NewHookRegistry() *HookRegistry {
	return &HookRegistry{
		hooks: make(map[string][]HookFn),
	}
}

// Register adds a hook function for the given event.
// Hooks fire in registration order; first blocking result wins.
//
// CONCURRENCY: Register must only be called during initialization,
// before Agent.Run() is invoked. It is NOT safe for concurrent use.
func (r *HookRegistry) Register(event string, fn HookFn) {
	r.hooks[event] = append(r.hooks[event], fn)
}

// Fire dispatches all hooks for the given event and merges results.
// First non-empty string fields win. Bool fields use OR logic.
func (r *HookRegistry) Fire(event string, state *ScanState, args map[string]string) HookResult {
	merged := HookResult{}
	for _, fn := range r.hooks[event] {
		result := fn(state, args)
		if merged.Nudge == "" && result.Nudge != "" {
			merged.Nudge = result.Nudge
		}
		if result.Block {
			merged.Block = true
			if merged.BlockReason == "" {
				merged.BlockReason = result.BlockReason
			}
		}
		if result.ForceSkip {
			merged.ForceSkip = true
		}
		if merged.EmitMessage == "" && result.EmitMessage != "" {
			merged.EmitMessage = result.EmitMessage
		}
		if result.CleanupBrowser {
			merged.CleanupBrowser = true
		}
	}
	return merged
}

// ── Thresholds ───────────────────────────────────────────────────────────────

const (
	StuckBrowserThreshold = 60 // browser actions before nudge
	StuckSearchThreshold  = 45 // web searches before nudge
	StuckHardLimit        = 80 // total stuck iterations before force-skip
)

// ── Built-in Hooks ───────────────────────────────────────────────────────────

// RegisterDefaultHooks registers all built-in behavioral hooks.
func RegisterDefaultHooks(reg *HookRegistry) {
	// Order matters: tracking → detection → policy → reset
	reg.Register(OnToolCall, hookWorkTracker)
	reg.Register(OnToolCall, hookStuckTracker)
	reg.Register(OnToolCall, hookSubAgentAdvisor) // S4-2: broad-task + poll tracking
	reg.Register(OnStuckCheck, hookStuckNudge)
	reg.Register(OnToolResult, hookWAFDetector)
	reg.Register(OnToolResult, hookTechDetector)
	reg.Register(OnToolResult, hookSkillTracker) // S2-2: track loaded skills by name
	reg.Register(OnFinishAttempt, hookFinishGatekeeper)
	reg.Register(OnEmptyResponse, hookEmptyResponseHandler)
	reg.Register(OnNoToolResponse, hookNoToolHandler)
	reg.Register(OnIterationStart, hookSkillPreloader)      // S2-3: preload skills at iter 0
	reg.Register(OnIterationStart, hookAutoSkillSuggester)
	reg.Register(OnIterationStart, hookCVESuggester)
	reg.Register(OnIterationStart, hookSubAgentPollReminder) // S4-2: poll reminder
	reg.Register(OnHealthyResponse, hookResetOnSuccess)
}

// ── hookWorkTracker ──────────────────────────────────────────────────────────
// Replaces the trackWork() closure. Detects recon, injection, dirbusting,
// access control testing, scanner usage, and skill loading from tool calls.
func hookWorkTracker(state *ScanState, args map[string]string) HookResult {
	toolName := args["tool_name"]
	state.UniqueToolsUsed[toolName] = true

	if toolName == "terminal_execute" {
		state.TerminalCalls++
		cmd := strings.ToLower(args["command"])

		// Detect recon commands
		if strings.Contains(cmd, "nmap") || strings.Contains(cmd, "whatweb") ||
			strings.Contains(cmd, "curl -si") || strings.Contains(cmd, "curl -sk") ||
			strings.Contains(cmd, "httpx") || strings.Contains(cmd, "wappalyzer") ||
			strings.Contains(cmd, "ffuf") || strings.Contains(cmd, "gobuster") ||
			strings.Contains(cmd, "dirsearch") || strings.Contains(cmd, "katana") ||
			strings.Contains(cmd, "gospider") || strings.Contains(cmd, "wafw00f") ||
			// Chinese domestic recon tools
			strings.Contains(cmd, "fofa") || strings.Contains(cmd, "hunter") ||
			strings.Contains(cmd, "quake") || strings.Contains(cmd, "zoomeye") ||
			strings.Contains(cmd, "ehole") || strings.Contains(cmd, "tidefinger") ||
			strings.Contains(cmd, "shuize") || strings.Contains(cmd, "fscan") {
			state.ReconDone = true
		}

		// Detect directory busting
		if strings.Contains(cmd, "ffuf") || strings.Contains(cmd, "gobuster") ||
			strings.Contains(cmd, "dirsearch") || strings.Contains(cmd, "feroxbuster") ||
			strings.Contains(cmd, "dirb ") {
			state.DirBustingDone = true
		}

		// Detect injection testing
		if strings.Contains(cmd, "sqlmap") || strings.Contains(cmd, "dalfox") ||
			strings.Contains(cmd, "sleep(") || strings.Contains(cmd, "alert(") ||
			strings.Contains(cmd, "<script>") || strings.Contains(cmd, "' or ") ||
			strings.Contains(cmd, "' and ") || strings.Contains(cmd, "{{7*7}}") ||
			strings.Contains(cmd, "etc/passwd") || strings.Contains(cmd, "xalg0r1x") ||
			strings.Contains(cmd, "$ne") || strings.Contains(cmd, "$gt") ||
			strings.Contains(cmd, "__proto__") || strings.Contains(cmd, "%0d%0a") ||
			(strings.Contains(cmd, "content-length") && strings.Contains(cmd, "transfer-encoding")) {
			state.InjectionTested = true
		}

		// Detect access control testing (IDOR, auth bypass)
		if strings.Contains(cmd, "/user/1") || strings.Contains(cmd, "/user/2") ||
			strings.Contains(cmd, "id=1") || strings.Contains(cmd, "id=2") ||
			strings.Contains(cmd, "role=admin") || strings.Contains(cmd, "isadmin") ||
			strings.Contains(cmd, "x-forwarded-for") || strings.Contains(cmd, "x-original-url") ||
			(strings.Contains(cmd, "admin") && strings.Contains(cmd, "curl")) ||
			strings.Contains(cmd, "authorization") {
			state.AccessControlTested = true
		}

		// Detect scanner usage
		if strings.Contains(cmd, "nuclei") || strings.Contains(cmd, "sqlmap") ||
			strings.Contains(cmd, "dalfox") || strings.Contains(cmd, "ffuf") ||
			strings.Contains(cmd, "gobuster") ||
			strings.Contains(cmd, "wpscan") || strings.Contains(cmd, "joomscan") {
			state.ScannerUsed = true
		}

		// Detect API testing (kiterunner/kite or manual API probing)
		if strings.Contains(cmd, "kite") || strings.Contains(cmd, "kiterunner") ||
			strings.Contains(cmd, "swagger") || strings.Contains(cmd, "openapi") ||
			strings.Contains(cmd, "graphql") || strings.Contains(cmd, "api/v1") ||
			strings.Contains(cmd, "api/v2") {
			state.APITested = true
		}

		// Detect JS analysis (linkfinder/secretfinder or JS grep patterns)
		if strings.Contains(cmd, "linkfinder") || strings.Contains(cmd, "secretfinder") ||
			(strings.Contains(cmd, "js_files") && strings.Contains(cmd, "curl")) ||
			(strings.Contains(cmd, ".js") && (strings.Contains(cmd, "grep") || strings.Contains(cmd, "secret"))) {
			state.JSAnalysisDone = true
		}
	}

	if toolName == "read_skill" {
		state.SkillsLoaded++
	}

	return HookResult{}
}

// ── hookStuckTracker ─────────────────────────────────────────────────────────
// Tracks consecutive browser/search/python actions and domain stickiness.
// Updates counters on ScanState — the actual nudge/force-skip is in hookStuckNudge.
func hookStuckTracker(state *ScanState, args map[string]string) HookResult {
	toolName := args["tool_name"]

	if toolName == "browser_action" {
		state.ConsecutiveBrowser++
		state.ConsecutiveSearch = 0
		state.ConsecutivePython = 0

		// Extract domain from URL arg if present
		if u := args["url"]; u != "" {
			if parsed, parseErr := url.Parse(u); parseErr == nil && parsed.Host != "" {
				host := parsed.Hostname()
				if state.StuckDomain == "" || state.StuckDomain == host {
					state.StuckDomain = host
					state.StuckIterations++
				} else {
					// Different domain — reset
					state.StuckDomain = host
					state.StuckIterations = 1
					state.ConsecutiveBrowser = 1
				}
			}
		} else {
			// No URL arg (snapshot, click, etc.) — still on same domain
			state.StuckIterations++
		}
	} else if toolName == "web_search" {
		state.ConsecutiveSearch++
		state.ConsecutiveBrowser = 0
		state.ConsecutivePython = 0
		q := strings.ToLower(args["query"])
		// If searching for bypass/cloudflare/captcha/WAF, it's a stuck signal
		if strings.Contains(q, "bypass") || strings.Contains(q, "cloudflare") ||
			strings.Contains(q, "captcha") || strings.Contains(q, "waf") ||
			strings.Contains(q, "javascript challenge") || strings.Contains(q, "security check") ||
			strings.Contains(q, "403 forbidden") || strings.Contains(q, "access denied") {
			state.StuckIterations++
		}
	} else if toolName == "python_action" {
		// S1-5: Track consecutive python_action calls hitting the same domain.
		// Previously python_action was treated as "real progress" and reset all
		// stuck counters, allowing the agent to run 60+ Python scripts against
		// the same endpoint without ever triggering stuck detection.
		state.ConsecutivePython++
		state.ConsecutiveBrowser = 0
		state.ConsecutiveSearch = 0

		// Extract target domain from Python code (look for URLs)
		code := args["code"]
		if host := extractHostFromCode(code); host != "" {
			if state.StuckDomain == "" || state.StuckDomain == host {
				state.StuckDomain = host
				state.StuckIterations++
			} else {
				// Different domain — partial reset
				state.StuckDomain = host
				state.StuckIterations = 1
				state.ConsecutivePython = 1
			}
			state.LastPythonDomain = host
		} else if state.LastPythonDomain != "" {
			// Python code without explicit URL — assume same domain as last
			state.StuckIterations++
		}
	} else {
		// A non-browser, non-search, non-python tool call = real progress, reset counters
		if toolName != "add_note" && toolName != "read_notes" {
			state.ConsecutiveBrowser = 0
			state.ConsecutiveSearch = 0
			state.ConsecutivePython = 0
			state.StuckIterations = 0
			state.StuckDomain = ""
			state.LastPythonDomain = ""
		}
	}

	return HookResult{}
}

// extractHostFromCode attempts to extract a target hostname from Python code.
// Returns empty string if no URL found.
func extractHostFromCode(code string) string {
	// Simple heuristic: find the first http:// or https:// URL in the code
	for _, prefix := range []string{"https://", "http://"} {
		idx := strings.Index(code, prefix)
		if idx == -1 {
			continue
		}
		rest := code[idx+len(prefix):]
		// Find end of host (space, quote, slash, colon for port)
		var host string
		for i, ch := range rest {
			if ch == ' ' || ch == '"' || ch == '\'' || ch == '`' || ch == ')' || ch == '\n' {
				break
			}
			host = rest[:i+1]
		}
		// Strip port and path, keep just hostname
		if colonIdx := strings.Index(host, ":"); colonIdx != -1 {
			host = host[:colonIdx]
		}
		if host != "" && len(host) < 254 {
			return host
		}
	}
	return ""
}

// ── hookStuckNudge ───────────────────────────────────────────────────────────
// Fires on OnStuckCheck. Produces soft nudge or hard force-skip based on
// stuck counters accumulated by hookStuckTracker.
func hookStuckNudge(state *ScanState, args map[string]string) HookResult {
	if state.ReconOnlyMode {
		return HookResult{}
	}

	// Hard limit: force-skip after too many stuck iterations
	if state.StuckIterations >= StuckHardLimit {
		forceMsg := fmt.Sprintf(`⛔ EXHAUSTION LIMIT: You have spent %d iterations on %q. You have exhausted browser-based approaches for this target. Close the browser and:
1. Try terminal-based testing (curl with different encodings/headers)
2. If terminal also fails, document what you tried in notes and move to the next target
3. This is NOT a failure — some targets require out-of-band techniques or authenticated access

Move on now — other targets may have lower defenses.`, state.StuckIterations, state.StuckDomain)

		// Reset hard to prevent getting stuck again on the same domain
		state.StuckIterations = 0
		state.StuckDomain = ""
		state.ConsecutiveBrowser = 0
		state.ConsecutiveSearch = 0
		state.ConsecutivePython = 0
		state.LastPythonDomain = ""

		return HookResult{
			Nudge:          forceMsg,
			ForceSkip:      true,
			CleanupBrowser: true,
			EmitMessage:    forceMsg,
		}
	}

	// Soft nudge: encourage the agent to pivot technique
	if (state.ConsecutiveBrowser >= StuckBrowserThreshold || state.ConsecutiveSearch >= StuckSearchThreshold || state.ConsecutivePython >= 10) && state.StuckIterations >= StuckBrowserThreshold {
		nudge := fmt.Sprintf(`⚠️ PIVOT REQUIRED: You have spent %d iterations on %q using %s. The current approach is not working — you need to change your technique, NOT give up.

MANDATORY NEXT STEPS (in order):
1. Load the relevant bypass skill: read_skill(name="xss") or read_skill(name="sql-injection") — skills contain advanced WAF bypass payloads
2. Close the browser and try curl/httpx directly with different User-Agent, encoding, and content-types
3. Try WAF bypass techniques: double-URL encoding, Unicode, null bytes, HTTP Parameter Pollution, chunked transfer encoding
4. Try different entry points: alternative endpoints, API routes, different HTTP methods (PUT, PATCH, DELETE)
5. If the WAF blocks everything after trying ALL of the above, THEN move to the next target

DO NOT give up without trying at least 3 different bypass techniques from the loaded skills.`, state.StuckIterations, state.StuckDomain, stuckToolName(state))

		// Reset so the nudge doesn't fire every iteration
		state.ConsecutiveBrowser = 0
		state.ConsecutiveSearch = 0
		state.ConsecutivePython = 0

		return HookResult{
			Nudge:       nudge,
			EmitMessage: nudge,
		}
	}

	return HookResult{}
}

// stuckToolName returns a human-readable label for which tool type triggered the stuck condition.
func stuckToolName(state *ScanState) string {
	switch {
	case state.ConsecutivePython >= 10:
		return "python scripts"
	case state.ConsecutiveBrowser >= StuckBrowserThreshold:
		return "browser actions"
	case state.ConsecutiveSearch >= StuckSearchThreshold:
		return "web searches"
	default:
		return "repeated actions"
	}
}

// ── hookWAFDetector ──────────────────────────────────────────────────────────
// Detects WAF/Cloudflare/security middleware from tool output patterns.
func hookWAFDetector(state *ScanState, args map[string]string) HookResult {
	output := strings.ToLower(args["output"])
	errorMsg := strings.ToLower(args["error"])
	combined := output + " " + errorMsg

	wafSignals := []string{
		// Overseas WAFs
		"cloudflare", "akamai", "incapsula", "sucuri",
		"mod_security", "modsecurity", "aws waf", "azure front door",
		"checking your browser", "please wait while we verify",
		"access denied", "403 forbidden", "request blocked",
		"your request has been blocked", "security check",
		"ray id", "cf-ray", "attention required",
		// Chinese domestic WAFs — behavioral signals
		"aliyun", "alicloud", "x-aliyun", "tencent", "x-tencent", "x-ctcdn",
		"huawei", "x-huawei", "safeline", "chaitin", "wangsu", "wscdn",
		"nsfocus", "qianxin", "safedog", "sangfor", "knownsec",
		"dbappsecurity", "djbh",
		// Chinese WAF challenge pages
		"请输入验证码", "访问验证", "安全检查", "请求被拦截",
		"您的访问被拦截", "waf防护", "网站防火墙",
	}

	for _, signal := range wafSignals {
		if strings.Contains(combined, signal) {
			if !state.WAFDetected {
				state.WAFDetected = true
				return HookResult{
					EmitMessage: fmt.Sprintf("🛡️ WAF/Security middleware detected: %q — loading bypass techniques will help", signal),
				}
			}
			return HookResult{}
		}
	}

	return HookResult{}
}

// ── hookTechDetector ─────────────────────────────────────────────────────────
// Detects technology stack from HTTP headers and response patterns.
func hookTechDetector(state *ScanState, args map[string]string) HookResult {
	output := strings.ToLower(args["output"])

	techSignals := map[string][]string{
		"php":        {"x-powered-by: php", "phpsessid", ".php", "laravel", "symfony", "wordpress", "wp-content"},
		"nodejs":     {"x-powered-by: express", "connect.sid", "node.js", "next.js", "nuxt"},
		"java":       {"x-powered-by: servlet", "jsessionid", "java", "spring", "tomcat", "thymeleaf", "struts"},
		"python":     {"x-powered-by: flask", "x-powered-by: django", "csrfmiddlewaretoken", "django", "flask", "fastapi"},
		"ruby":       {"x-powered-by: phusion", "ruby", "rails", "_rails_session"},
		"aspnet":     {"x-powered-by: asp.net", "x-aspnet-version", ".aspx", "asp.net", "__viewstate"},
		"graphql":    {"graphql", "introspectionquery", "__schema"},
		"firebase":   {"firebaseapp", "firebase", "firestore"},
		"cloudflare": {"cf-ray", "cloudflare"},
		// ── Chinese domestic frameworks ──
		"shiro":       {"rememberme", "remember_me", "deleteme"},
		"fastjson":    {"autotype is not support", "com.alibaba.fastjson"},
		"thinkphp":    {"thinkphp", "x-powered-by: thinkphp", "think_template"},
		"weblogic":    {"weblogic", "x-weblogic"},
		"tongda-oa":   {"td_oa", "tongda", "x-tongda"},
		"zhiyuan-oa":  {"zhiyuan", "seeyon", "x-seeyon"},
		"landray-oa":  {"landray", "lk_oa", "ekp"},
		"yonyou-oa":   {"yonyou", "ufida", "nc_cloud", "u8cloud"},
		"jeecgboot":   {"jeecg"},
		"tengine":     {"server: tengine"},
		"openresty":   {"server: openresty"},
	}

	detected := false
	for tech, signals := range techSignals {
		if state.DetectedTechs[tech] {
			continue // already detected
		}
		for _, signal := range signals {
			if strings.Contains(output, signal) {
				state.DetectedTechs[tech] = true
				detected = true
				break
			}
		}
	}

	if detected {
		techs := make([]string, 0, len(state.DetectedTechs))
		for t := range state.DetectedTechs {
			techs = append(techs, t)
		}
		return HookResult{
			EmitMessage: fmt.Sprintf("🔍 Tech stack detected: %s", strings.Join(techs, ", ")),
		}
	}

	return HookResult{}
}

// ── hookFinishGatekeeper ─────────────────────────────────────────────────────
// Replaces canFinish() closure. Decides if the agent has done enough work.
func hookFinishGatekeeper(state *ScanState, args map[string]string) HookResult {
	state.FinishAttempts++

	// Discovery mode (Phase 1 enumeration): allow finish after minimum work
	if state.DiscoveryMode {
		if state.TerminalCalls < 3 {
			if state.ReconOnlyMode {
				return HookResult{
					Block:       true,
					BlockReason: fmt.Sprintf("Recon-only scan: only %d commands executed. Run at least 3 reconnaissance tools (for example dig/nslookup, nmap/naabu, httpx/whatweb/curl -I) before finishing.", state.TerminalCalls),
				}
			}
			return HookResult{
				Block:       true,
				BlockReason: fmt.Sprintf("Discovery phase: only %d commands executed. Run at least 3 enumeration tools (subfinder, crt.sh, findomain, assetfinder) before finishing.", state.TerminalCalls),
			}
		}
		return HookResult{}
	}

	iter := state.Iteration

	// Absolute minimum: at least 3 iterations (sanity floor)
	if iter < 3 {
		return HookResult{
			Block:       true,
			BlockReason: fmt.Sprintf("Only %d iterations completed. Run at least basic recon before finishing.", iter+1),
		}
	}

	// If agent has done very little (< 5 terminal commands), reject
	if state.TerminalCalls < 5 {
		return HookResult{
			Block:       true,
			BlockReason: fmt.Sprintf("Only %d commands executed. You haven't done enough testing. Run port scanning, directory brute-forcing, and parameter testing before finishing.", state.TerminalCalls),
		}
	}

	// If recon wasn't done, reject
	if !state.ReconDone {
		return HookResult{
			Block:       true,
			BlockReason: "No reconnaissance detected. You must at least run: port scanning (nmap), directory discovery (ffuf/gobuster), and technology fingerprinting (whatweb/curl -sI) before finishing.",
		}
	}

	// After basic threshold, evaluate work quality
	if state.TerminalCalls >= 10 && state.ReconDone {
		if iter < 15 {
			missing := []string{}
			if !state.InjectionTested {
				missing = append(missing, "manual injection testing (SQLi, XSS, SSRF, NoSQL, SSTI)")
			}
			if !state.DirBustingDone {
				missing = append(missing, "directory brute-forcing (ffuf/gobuster/dirsearch)")
			}
			if !state.AccessControlTested {
				missing = append(missing, "access control testing (IDOR, auth bypass, role testing)")
			}
			// Soft nudge for API/JS analysis — not hard blockers, but recommended
			suggestions := []string{}
			if !state.APITested && len(missing) == 0 {
				suggestions = append(suggestions, "API endpoint testing (kiterunner/kite, swagger/openapi probing)")
			}
			if !state.JSAnalysisDone && len(missing) == 0 {
				suggestions = append(suggestions, "JavaScript analysis (linkfinder, secretfinder)")
			}
			if len(missing) > 0 {
				return HookResult{
					Block:       true,
					BlockReason: fmt.Sprintf("Recon is done but you haven't completed: %s. Continue testing before finishing.", strings.Join(missing, ", ")),
				}
			}
			if len(suggestions) > 0 {
				return HookResult{
					Nudge: fmt.Sprintf("Tip: Consider running %s before finishing for a more thorough scan.", strings.Join(suggestions, " and ")),
				}
			}
		}
		// Work quality is acceptable — check iteration floor and first-attempt nudge below
	} else if iter < 35 {
		// Between threshold with < 10 commands: nudge to do more
		missing := []string{}
		if !state.InjectionTested {
			missing = append(missing, "manual parameter testing (SQLi, XSS, SSRF, NoSQL, SSTI, CRLF)")
		}
		if !state.DirBustingDone {
			missing = append(missing, "directory discovery (ffuf/gobuster/dirsearch)")
		}
		if !state.AccessControlTested {
			missing = append(missing, "access control testing (IDOR, privilege escalation, auth bypass)")
		}
		if len(missing) > 0 {
			return HookResult{
				Block:       true,
				BlockReason: fmt.Sprintf("Still missing: %s. Continue testing before finishing.", strings.Join(missing, ", ")),
			}
		}
	}

	// Generous allowance after 35 iterations regardless
	// (iter >= 35 always passes through to first-attempt check below)

	// First finish attempt nudge: reconsider if < 35 iterations
	if state.FinishAttempts == 1 && iter < 35 {
		scannerNote := ""
		if !state.ScannerUsed {
			scannerNote = "\n- You haven't used any automated scanners (nuclei/ffuf) yet — consider running them on promising endpoints"
		}
		skillNote := ""
		// S2-2: Use LoadedSkills (successful loads only) instead of SkillsLoaded
		// (which counts all attempts including failures).
		if len(state.LoadedSkills) == 0 {
			skillNote = "\n- ⚠️ You haven't loaded ANY deep knowledge skills (read_skill). Load skills for the target's tech stack to get expert-level payloads and bypass techniques!"
		}
		nudgeMsg := fmt.Sprintf(`⚠️ Are you SURE you want to finish? You still have capacity to test more.

Before finishing, verify you have covered:
- All discovered endpoints and parameters tested MANUALLY
- Common vulnerability classes (SQLi, XSS, SSRF, IDOR, broken auth)
- Technology-specific CVEs
- API endpoints found in JavaScript files%s%s

If you have truly covered everything, call finish again. Otherwise, continue testing.`, scannerNote, skillNote)

		return HookResult{
			Block:       true,
			BlockReason: nudgeMsg,
		}
	}

	return HookResult{}
}

// ── hookEmptyResponseHandler ─────────────────────────────────────────────────
// Handles LLM returning empty responses. Nudges after 5, force-stops after 12.
func hookEmptyResponseHandler(state *ScanState, args map[string]string) HookResult {
	state.EmptyResponseCount++

	if state.EmptyResponseCount >= 12 {
		return HookResult{
			ForceSkip:   true,
			EmitMessage: "⛔ LLM returned 12 consecutive empty responses. Force finishing to prevent infinite loop.",
		}
	}

	if state.EmptyResponseCount >= 5 {
		return HookResult{
			Nudge: "Your last responses were empty. You MUST call a tool NOW. Use terminal_execute to run your next command, or call finish if you are truly done.",
		}
	}

	return HookResult{}
}

// ── hookNoToolHandler ────────────────────────────────────────────────────────
// Handles LLM responding without any tool calls. Nudges after 3, force-stops after 15.
func hookNoToolHandler(state *ScanState, args map[string]string) HookResult {
	state.NoToolCount++

	if state.NoToolCount >= 15 {
		return HookResult{
			ForceSkip:   true,
			EmitMessage: "⛔ LLM failed to call any tools for 15 consecutive responses. Force finishing.",
		}
	}

	if state.NoToolCount >= 3 {
		return HookResult{
			Nudge: `You MUST use tools to interact with the target. Do not just explain — take action NOW.

To execute a command, use:
<function=terminal_execute>
<parameter=command>your command here</parameter>
</function>

To finish the task, use:
<function=finish>
<parameter=summary>Your summary here</parameter>
</function>

Call a tool NOW in your next response.`,
		}
	}

	return HookResult{
		Nudge: "Please use the available tools by calling them with the XML format shown in the system prompt. Do not just describe what you would do — actually call the tools.",
	}
}

// ── hookAutoSkillSuggester ───────────────────────────────────────────────────
// S2-1: Phase-aware skill recommendation with staged escalation.
//
// Previously this hook only fired once at iteration 15 — far too late for the
// agent to benefit from skill knowledge during the critical recon→exploitation
// transition. The new staged approach fires progressively:
//
//   Stage 1 (iteration ≥ 5):  Initial informational nudge when techs are first
//                              detected. Soft tone, one-line suggestion.
//   Stage 2 (iteration ≥ 10):  Stronger reminder if skills still not loaded.
//                              Includes specific payload references.
//   Stage 3 (iteration ≥ 15):  Final urgent nudge (original behavior, one-shot).
//
// Each stage fires at most once. Early fire happens as soon as techs are
// detected and the agent has had a few iterations of recon to gather data.
func hookAutoSkillSuggester(state *ScanState, args map[string]string) HookResult {
	if state.ReconOnlyMode {
		return HookResult{}
	}

	if len(state.DetectedTechs) == 0 && !state.WAFDetected {
		return HookResult{} // no tech data to suggest from
	}

	// S2-2: Build list of relevant skills with reasons, then filter out
	// already-loaded ones. This replaces the old blanket suppression
	// (SkillsLoaded > 0 → stop all suggestions) with per-skill filtering,
	// so the agent continues to get nudged for skills it hasn't loaded yet.
	type skillRec struct {
		name   string
		reason string
	}

	techSkillMap := map[string]string{
		"php":    "sql-injection",
		"nodejs": "prototype-pollution",
		"java":   "ssti",
		"python": "ssti",
		"aspnet": "sql-injection",
		// ── Chinese domestic framework → skill mappings ──
		"shiro":      "insecure-deserialization",  // Shiro deserialization RCE
		"fastjson":   "insecure-deserialization",  // fastjson deserialization RCE
		"thinkphp":   "ssti",                      // ThinkPHP SSTI/RCE
		"weblogic":   "insecure-deserialization",  // WebLogic deserialization RCE
		"tongda-oa":  "sql-injection",             // Tongda OA SQL injection
		"zhiyuan-oa": "ssti",                      // Zhiyuan OA template injection
		"yonyou-oa":  "sql-injection",             // Yonyou OA SQL injection
		"jeecgboot":  "sql-injection",             // JeecgBoot SQL injection
	}

	var relevant []skillRec
	seen := map[string]bool{} // deduplicate by skill name
	for tech := range state.DetectedTechs {
		if skill, ok := techSkillMap[tech]; ok && !seen[skill] {
			seen[skill] = true
			relevant = append(relevant, skillRec{name: skill, reason: fmt.Sprintf("for %s targets", tech)})
		}
	}

	if state.WAFDetected {
		if !seen["xss"] {
			seen["xss"] = true
			relevant = append(relevant, skillRec{name: "xss", reason: "for WAF bypass payloads"})
		}
		if !seen["sql-injection"] {
			seen["sql-injection"] = true
			relevant = append(relevant, skillRec{name: "sql-injection", reason: "for WAF bypass payloads"})
		}
	}

	// Filter out already-loaded skills (case-insensitive match)
	loadedSet := make(map[string]bool)
	for _, s := range state.LoadedSkills {
		loadedSet[strings.ToLower(s)] = true
	}
	var pending []skillRec
	for _, r := range relevant {
		if !loadedSet[strings.ToLower(r.name)] {
			pending = append(pending, r)
		}
	}

	if len(pending) == 0 {
		return HookResult{} // all relevant skills already loaded
	}

	// Format pending suggestions
	suggestionLines := make([]string, len(pending))
	for i, r := range pending {
		suggestionLines[i] = fmt.Sprintf("read_skill(name=%q) %s", r.name, r.reason)
	}
	suggestionText := strings.Join(suggestionLines, "\n")

	// Adjust wording based on whether some skills are already loaded
	alreadyLoaded := len(state.LoadedSkills) > 0

	// ── Stage 1: Early informational nudge (iteration ≥ 5) ──
	if state.Iteration >= 5 && !state.SkillSuggestionStage1Fired {
		state.SkillSuggestionStage1Fired = true
		prefix := "Consider loading relevant skills"
		if alreadyLoaded {
			prefix = "Additional skills are available — consider loading them"
		}
		return HookResult{
			Nudge: fmt.Sprintf(`💡 SKILL TIP: You've detected technologies on the target. %s for better testing:
%s

Skills contain expert-level payloads and bypass techniques — loading them now (before exploitation) saves iterations later.`, prefix, suggestionText),
		}
	}

	// ── Stage 2: Stronger reminder (iteration ≥ 10) ──
	if state.Iteration >= 10 && !state.SkillSuggestionStage2Fired {
		state.SkillSuggestionStage2Fired = true
		return HookResult{
			Nudge: fmt.Sprintf(`⚠️ SKILLS NOT LOADED: You're %d iterations in and haven't loaded all relevant deep-knowledge skills. Detected techs have known vulnerability patterns — load these skills NOW:
%s

Skills contain WAF bypass payloads, injection chains, and technology-specific attack vectors that dramatically improve testing depth. Don't test blind — load the right skill first.`, state.Iteration, suggestionText),
		}
	}

	// ── Stage 3: Final urgent nudge (iteration ≥ 15, one-shot) ──
	if state.Iteration >= 15 && !state.SkillSuggestionFired {
		state.SkillSuggestionFired = true
		return HookResult{
			Nudge: fmt.Sprintf(`🔴 CRITICAL — SKILLS STILL NOT LOADED at iteration %d! You have detected technologies but haven't loaded all the relevant deep knowledge skills. This is the FINAL reminder.
%s

Load these skills immediately — they contain the exact payloads, bypass techniques, and attack chains needed for the detected tech stack. Testing without them is leaving vulnerabilities undiscovered.`, state.Iteration, suggestionText),
		}
	}

	return HookResult{}
}

// ── hookCVESuggester ──────────────────────────────────────────────────────────
// On iteration start, suggests querying Exploit-DB for known CVEs if the tech
// stack has been fingerprinted but no vuln_match has been called yet.
// Fires once at iteration 8 (earlier than skill suggestion) to give the agent
// time to query CVE data before diving into exploitation.
func hookCVESuggester(state *ScanState, args map[string]string) HookResult {
	if state.ReconOnlyMode {
		return HookResult{}
	}

	// Fire once at iteration >= 8 — early enough to inform the rest of the scan
	if state.Iteration < 8 || state.CVESuggestionFired {
		return HookResult{}
	}

	// Only suggest if vuln_match hasn't been called yet
	if state.UniqueToolsUsed["vuln_match"] {
		return HookResult{}
	}

	if len(state.DetectedTechs) == 0 {
		return HookResult{} // no tech data to suggest from
	}

	// Map detected tech categories to typical product names for Exploit-DB search
	techProductMap := map[string]string{
		"php":        "PHP",
		"nodejs":     "Node.js",
		"java":       "Apache Tomcat",
		"python":     "Django",
		"ruby":       "Ruby on Rails",
		"aspnet":     "ASP.NET",
		"cloudflare": "Cloudflare",
		"firebase":   "Firebase",
		"graphql":    "GraphQL",
	}

	suggestions := []string{}
	seenProducts := map[string]bool{}

	for tech := range state.DetectedTechs {
		if product, ok := techProductMap[tech]; ok && !seenProducts[product] {
			seenProducts[product] = true
			suggestions = append(suggestions, fmt.Sprintf("vuln_match(product=%q)", product))
		}
	}

	if len(suggestions) == 0 {
		return HookResult{}
	}

	state.CVESuggestionFired = true
	return HookResult{
		Nudge: fmt.Sprintf(`💡 CVE CHECK RECOMMENDATION: You have fingerprinted the target technology stack but haven't checked for known CVEs yet. The vuln_match tool queries Exploit-DB for publicly known exploits and PoCs.

Try these:
%s

This will return CVE IDs, exploit descriptions, local file paths, and guidance for manual review. Catching a known CVE early can save hours of manual testing.`, strings.Join(suggestions, "\n")),
	}
}

// ── hookSkillTracker ──────────────────────────────────────────────────────────
// S2-2: Tracks which skills have been successfully loaded by name.
// Fires on OnToolResult — only records the skill if the load was successful
// (non-empty output, no error). This enables per-skill suggestion filtering
// instead of the blanket "SkillsLoaded > 0 → stop all suggestions" behavior.
func hookSkillTracker(state *ScanState, args map[string]string) HookResult {
	if args["tool_name"] != "read_skill" {
		return HookResult{}
	}

	// Only track successful loads
	if args["error"] != "" || args["output"] == "" {
		return HookResult{}
	}

	skillName := strings.TrimSpace(args["name"])
	if skillName == "" {
		return HookResult{}
	}

	// Avoid duplicates
	lower := strings.ToLower(skillName)
	for _, s := range state.LoadedSkills {
		if strings.ToLower(s) == lower {
			return HookResult{}
		}
	}

	state.LoadedSkills = append(state.LoadedSkills, skillName)
	return HookResult{
		EmitMessage: fmt.Sprintf("📚 Skill loaded: %s (total: %d)", skillName, len(state.LoadedSkills)),
	}
}

// ── hookResetOnSuccess ───────────────────────────────────────────────────────
// Centralizes counter resets that were previously scattered in agent.go.
// Fires on OnHealthyResponse (a non-empty response that contained tool calls).
func hookResetOnSuccess(state *ScanState, args map[string]string) HookResult {
	state.ConsecutiveErrors = 0
	state.EmptyResponseCount = 0
	state.NoToolCount = 0
	state.RateLimitCount = 0 // S3-4: reset rate-limit backoff on success
	return HookResult{}
}

// ── hookSubAgentAdvisor ──────────────────────────────────────────────────────
// S4-2: Fires on OnToolCall for create_agent / spawn_agent. Detects overly
// broad task descriptions and nudges the LLM to split them into focused
// sub-tasks. Also tracks check_agent / wait_agent calls for poll-reminder
// coordination.
func hookSubAgentAdvisor(state *ScanState, args map[string]string) HookResult {
	toolName := args["tool_name"]
	task := args["task"]

	switch toolName {
	case "create_agent", "spawn_agent":
		state.SubAgentsSpawned++

		// Detect broad task descriptions (only nudge once to avoid spam)
		if !state.SubAgentSplitNudged && isBroadTask(task) {
			state.SubAgentSplitNudged = true
			return HookResult{
				Nudge: fmt.Sprintf(`💡 SUB-AGENT TASK TIP: The task you assigned to '%s' covers multiple objectives. For better results, consider splitting broad tasks into focused sub-agents:

  spawn_agent(name="Port Scanner",      task="nmap service enumeration on %s")
  spawn_agent(name="Directory Hunter",  task="ffuf directory brute-forcing on %s")
  spawn_agent(name="Vuln Tester",       task="nuclei + manual injection testing on %s")

You can run up to 3 sub-agents in parallel. Focused tasks complete faster and produce cleaner results. If this task is already focused, proceed as-is.`, args["name"], args["target"], args["target"], args["target"]),
			}
		}

	case "check_agent", "wait_agent":
		state.SubAgentsPolled++
		// Reset poll-nudge tracker so re-nudging is possible after a poll
		state.SubAgentPollNudgeIter = state.Iteration
	}

	return HookResult{}
}

// isBroadTask returns true if a sub-agent task description is too broad
// and should be split into focused sub-tasks.
func isBroadTask(task string) bool {
	lower := strings.ToLower(task)

	// Indicator phrases that signal an overly broad scope
	broadPhrases := []string{
		"full security audit", "comprehensive scan", "test everything",
		"all vulnerabilities", "complete pentest", "full pentest",
		"scan everything", "test all", "full assessment",
		"complete security", "thorough scan", "exhaustive scan",
	}
	for _, p := range broadPhrases {
		if strings.Contains(lower, p) {
			return true
		}
	}

	// Multiple action verbs suggest multiple objectives
	verbs := 0
	for _, v := range []string{"scan", "test", "find", "enumerate", "check", "brute", "fuzz", "exploit", "inject"} {
		if strings.Contains(lower, v) {
			verbs++
		}
	}
	if verbs >= 3 {
		return true
	}

	// Very long task descriptions (> 200 chars) with conjunctions
	if len(task) > 200 && (strings.Contains(lower, " and ") || strings.Contains(lower, ", then ")) {
		return true
	}

	return false
}

// ── hookSubAgentPollReminder ─────────────────────────────────────────────────
// S4-2: Fires on OnIterationStart. When sub-agents are running and the LLM
// hasn't polled their status in several iterations, gently reminds it that
// results may be ready. This works in concert with the S4-1 auto-injection
// mechanism — if results were already auto-injected, the reminder is skipped
// because CollectCompletedAgents will have cleared the completed set.
func hookSubAgentPollReminder(state *ScanState, args map[string]string) HookResult {
	running := agentsgraph.GetRunningCount()
	if running == 0 {
		return HookResult{}
	}

	// Only nudge if it's been ≥ 5 iterations since the last poll or nudge
	lastCheck := state.SubAgentPollNudgeIter
	gap := state.Iteration - lastCheck
	if gap < 5 {
		return HookResult{}
	}

	state.SubAgentPollNudgeIter = state.Iteration
	return HookResult{
		Nudge: fmt.Sprintf(`💡 SUB-AGENT STATUS: %d sub-agent(s) are still running. You can:
  - Continue working on other tasks (results will be auto-injected when ready)
  - Use check_agent(agent_id=...) to get partial results
  - Use wait_agent(agent_id=...) to block until completion`, running),
	}
}

// ── hookSkillPreloader ───────────────────────────────────────────────────────
// S2-3: Fires at iteration 0 to proactively suggest loading relevant skills
// BEFORE recon begins. Analyzes target URL patterns and instruction keywords
// to recommend specific skills that the agent should load immediately.
//
// This complements hookAutoSkillSuggester (which fires at iteration ≥ 5 based
// on detected technologies) by front-loading skill suggestions when the target
// or instruction already hints at what will be tested.
func hookSkillPreloader(state *ScanState, args map[string]string) HookResult {
	if state.SkillPreloadFired || state.ReconOnlyMode {
		return HookResult{}
	}

	// Only fire at iteration 0 (the very first iteration)
	if state.Iteration != 0 {
		return HookResult{}
	}

	type skillRec struct {
		name   string
		reason string
	}

	var recs []skillRec
	seen := map[string]bool{}
	addRec := func(name, reason string) {
		lower := strings.ToLower(name)
		if !seen[lower] {
			seen[lower] = true
			recs = append(recs, skillRec{name: name, reason: reason})
		}
	}

	// ── Analyze target URL patterns ──
	for _, target := range state.Targets {
		lower := strings.ToLower(target)

		// API endpoints → API testing skills
		if strings.Contains(lower, "api.") || strings.Contains(lower, "/api/") ||
			strings.Contains(lower, "/api/v") || strings.Contains(lower, "/v1/") ||
			strings.Contains(lower, "/v2/") {
			addRec("idor", "API target — test for broken object-level authorization")
			addRec("broken-function-level-authorization", "API target — test for BFLA")
			addRec("nosql-injection", "API target — common NoSQL injection surface")
		}

		// GraphQL endpoints
		if strings.Contains(lower, "graphql") {
			addRec("graphql-advanced", "GraphQL endpoint detected")
		}

		// PHP applications
		if strings.Contains(lower, ".php") {
			addRec("sql-injection", "PHP target — SQL injection is prevalent")
		}

		// WordPress
		if strings.Contains(lower, "wordpress") || strings.Contains(lower, "wp-content") ||
			strings.Contains(lower, "wp-admin") || strings.Contains(lower, "wp-login") {
			addRec("sql-injection", "WordPress target — SQL injection common in plugins")
			addRec("xss", "WordPress target — XSS common in plugin output")
		}

		// Admin panels
		if strings.Contains(lower, "/admin") || strings.Contains(lower, "/dashboard") {
			addRec("authentication-jwt", "Admin panel — test auth mechanisms")
			addRec("idor", "Admin interface — test for IDOR")
		}

		// File upload endpoints
		if strings.Contains(lower, "upload") || strings.Contains(lower, "/upload") {
			addRec("insecure-file-uploads", "Upload endpoint detected")
		}

		// Login/auth pages
		if strings.Contains(lower, "login") || strings.Contains(lower, "auth") ||
			strings.Contains(lower, "signin") || strings.Contains(lower, "oauth") {
			addRec("authentication-jwt", "Auth endpoint detected")
			addRec("oauth2-attacks", "Auth endpoint — test OAuth flows")
			addRec("2fa-mfa-bypass", "Auth endpoint — test MFA bypass")
		}
	}

	// ── Analyze instruction keywords (subset of buildClosingInstruction) ──
	lowerInstr := strings.ToLower(state.Instruction)

	kwSkillMap := []struct {
		keywords []string
		skill    string
		reason   string
	}{
		{[]string{"xss", "cross-site scripting"}, "xss", "instruction mentions XSS"},
		{[]string{"sql", "sqli", "injection"}, "sql-injection", "instruction mentions SQL injection"},
		{[]string{"ssti", "template injection"}, "ssti", "instruction mentions SSTI"},
		{[]string{"ssrf"}, "ssrf", "instruction mentions SSRF"},
		{[]string{"prototype", "pollution"}, "prototype-pollution", "instruction mentions prototype pollution"},
		{[]string{"smuggl", "desync"}, "http-request-smuggling", "instruction mentions HTTP smuggling"},
		{[]string{"deserializ", "gadget"}, "insecure-deserialization", "instruction mentions deserialization"},
		{[]string{"cors"}, "cors-exploitation", "instruction mentions CORS"},
		{[]string{"csrf"}, "csrf", "instruction mentions CSRF"},
		{[]string{"xxe", "xml"}, "xxe", "instruction mentions XXE"},
		{[]string{"nosql", "mongo"}, "nosql-injection", "instruction mentions NoSQL injection"},
		{[]string{"websocket"}, "websocket-hijacking", "instruction mentions WebSocket"},
		{[]string{"idor", "access control", "bola"}, "idor", "instruction mentions IDOR/access control"},
		{[]string{"graphql"}, "graphql-advanced", "instruction mentions GraphQL"},
		{[]string{"file upload", "upload", "webshell"}, "insecure-file-uploads", "instruction mentions file uploads"},
		{[]string{"jwt", "json web token"}, "authentication-jwt", "instruction mentions JWT"},
		{[]string{"race", "toctou"}, "race-conditions", "instruction mentions race conditions"},
		{[]string{"cache", "poisoning"}, "cache-poisoning", "instruction mentions cache poisoning"},
		{[]string{"rce", "command injection", "os command"}, "rce", "instruction mentions RCE/command injection"},
		{[]string{"path traversal", "lfi", "rfi"}, "path-traversal-lfi-rfi", "instruction mentions path traversal"},
		{[]string{"business logic"}, "business-logic", "instruction mentions business logic"},
		{[]string{"2fa", "mfa", "two-factor"}, "2fa-mfa-bypass", "instruction mentions MFA"},
		{[]string{"oauth", "openid"}, "oauth2-attacks", "instruction mentions OAuth"},
		{[]string{"host header"}, "host-header-attacks", "instruction mentions host header attacks"},
		{[]string{"information disclosure", "info disclosure"}, "information-disclosure", "instruction mentions info disclosure"},
		{[]string{"clickjack"}, "clickjacking", "instruction mentions clickjacking"},
		{[]string{"prompt injection", "chatbot", "ai assistant"}, "web-llm-attacks", "instruction mentions LLM/AI"},
		{[]string{"path traversal", "directory traversal"}, "path-traversal-lfi-rfi", "instruction mentions path traversal"},
	}

	for _, km := range kwSkillMap {
		for _, kw := range km.keywords {
			if strings.Contains(lowerInstr, kw) {
				addRec(km.skill, km.reason)
				break
			}
		}
	}

	if len(recs) == 0 {
		state.SkillPreloadFired = true
		return HookResult{}
	}

	state.SkillPreloadFired = true

	// Build suggestion text
	lines := make([]string, len(recs))
	for i, r := range recs {
		lines[i] = fmt.Sprintf("  read_skill(name=%q) — %s", r.name, r.reason)
	}

	return HookResult{
		Nudge: fmt.Sprintf(`📚 PRE-RECON SKILL SUGGESTION: Based on your target and instructions, load these skills BEFORE starting recon. This gives you expert-level payloads and methodology from the start:

%s

Load these now (iteration 0), then begin recon. Having the right skill loaded before testing saves 5-10 iterations of trial-and-error later.`, strings.Join(lines, "\n")),
	}
}

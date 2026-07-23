// Package agent provides the core agent loop.
package agent

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"unicode/utf8"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

func (a *Agent) shouldBlockForPhaseRestriction(toolName string, toolArgs map[string]string) (bool, string) {
	if !isReconReportOnlyPhaseSelection(a.allowedPhases) {
		return false, ""
	}

	lowerTool := strings.ToLower(toolName)
	if lowerTool == "report_vulnerability" {
		return true, "report_vulnerability is out of scope for a reconnaissance/report-only scan. Record recon findings in notes and finish with a recon-focused summary instead."
	}

	combined := lowerTool
	for _, value := range toolArgs {
		combined += " " + strings.ToLower(value)
	}

	blockedPatterns := []string{
		"sqlmap", "dalfox", "nuclei", "nikto", "xsstrike", "commix",
		"tplmap", "ssrfmap", "msfconsole", "metasploit", "searchsploit",
		"exploit-db", "wpscan", "joomscan",
		"union select", "<script", "alert(", "sleep(", "pg_sleep",
		"waitfor delay", "../etc/passwd", "/etc/passwd", "169.254.169.254",
		"__proto__", "%0d%0a", "jndi:", "burp collaborator",
	}
	for _, pattern := range blockedPatterns {
		if strings.Contains(combined, pattern) {
			return true, fmt.Sprintf("Blocked %q because this scan is limited to reconnaissance and reporting. Allowed recon includes DNS records, IP resolution, ports, services, HTTP metadata, technologies, URLs, and non-exploit evidence collection.", pattern)
		}
	}

	return false, ""
}

func (a *Agent) shouldBlockForActivityPolicy(toolName string, toolArgs map[string]string) (bool, string) {
	passiveScan := normalizeActivityMode(a.scanIntensity) == activityModePassive
	passiveReconGuard := a.passiveReconGuardActive && a.shouldUsePassiveReconGuard()
	passiveRecon := normalizeActivityMode(a.reconMode) == activityModePassive && (a.discoveryMode || isReconReportOnlyPhaseSelection(a.allowedPhases) || passiveReconGuard)
	if !passiveScan && !passiveRecon {
		return false, ""
	}

	lowerTool := strings.ToLower(toolName)
	if lowerTool == "web_search" {
		if passiveReconGuard {
			a.recordPassiveReconLookup(toolName, toolArgs)
		}
		return false, ""
	}
	switch lowerTool {
	case "add_note", "read_notes", "finish", "list_skills", "read_skill", "report_vulnerability", "agentmail":
		return false, ""
	case "browser_action", "page_agent":
		if passiveReconGuard {
			a.recordPassiveReconBlock()
		}
		return true, passivePolicyBlockReason(passiveScan)
	}

	combined := lowerTool
	for _, value := range toolArgs {
		combined += " " + strings.ToLower(value)
	}
	if isAllowedPassiveLookup(combined, a.activityHosts) {
		if passiveReconGuard {
			a.recordPassiveReconLookup(toolName, toolArgs)
		}
		return false, ""
	}
	if containsActiveAccessPattern(combined) {
		if passiveReconGuard {
			a.recordPassiveReconBlock()
		}
		return true, passivePolicyBlockReason(passiveScan)
	}
	if referencesActivityTarget(combined, a.activityHosts) {
		if isAllowedLocalArtifactAnalysis(lowerTool, toolArgs) {
			if passiveReconGuard {
				a.recordPassiveReconLookup(toolName, toolArgs)
			}
			return false, ""
		}
		if passiveReconGuard {
			a.recordPassiveReconBlock()
		}
		return true, passivePolicyBlockReason(passiveScan)
	}
	return false, ""
}

// shouldBlockForOutOfScope rejects Gated_Tool calls whose arguments
// reference the operator's own machine or local network — loopback,
// RFC1918, link-local, ULA, unspecified, hostnames that resolve to
// any of those, or the dashboard's own bind:port listener. Runs
// unconditionally — even in active mode — so the agent cannot pivot
// into the operator's box from a Gated_Tool.
//
// Tools subject to this gate (Gated_Tools):
//
//   - terminal_execute, python_action, browser_action, page_agent,
//     pageagent — anything that can hit a network target.
//   - report_vulnerability — files findings; the explicit
//     target/endpoint arguments are checked too.
//
// All other tools (notes, finish, web_search, agentmail, list_skills,
// read_skill, etc.) bypass this gate entirely — they are exempt
// because they don't probe targets.
//
// Activity_Hosts (a.activityHosts) is intentionally NOT consulted
// here. Engagement-scope policing is no longer the agent guard's
// job; this function only protects the operator's machine and
// listener (per design.md → "Open Question: Requirement 3.7"). The
// Local_Or_Listener_Host check fires regardless of whether scope is
// populated.
//
// Returns (false, "") when:
//
//   - the tool is not in the gated list,
//   - the args don't reference any host-shaped token,
//   - none of the referenced hosts are Local_Or_Listener_Hosts.
func (a *Agent) shouldBlockForOutOfScope(toolName string, toolArgs map[string]string) (bool, string) {
	lowerTool := strings.ToLower(toolName)
	switch lowerTool {
	case "terminal_execute", "python_action", "browser_action", "page_agent", "pageagent",
		"report_vulnerability":
		// gated
	default:
		return false, ""
	}

	// Pull every host-looking token from the args. An empty result
	// just means no host was named (e.g. hostless local-artifact
	// commands like grep/awk/jq) — let those flow through.
	hosts := extractHostsFromArgs(toolArgs)
	for _, h := range hosts {
		if scopeguard.IsLocalOrListener(a.localGuard, h) {
			return true, fmt.Sprintf(
				"%q points at the operator's machine or local network. "+
					"Refusing to probe localhost / RFC1918 / the dashboard's "+
					"listener from a Gated_Tool.", h,
			)
		}
	}

	// Belt-and-braces leg for report_vulnerability: validate the
	// explicit `target` and `endpoint` arguments directly against
	// the Local_Or_Listener_Host classifier. The findings handler
	// must not file a report against the operator's own machine
	// even if extractHostsFromArgs missed the token shape.
	// Activity_Hosts is NOT consulted here — engagement-scope
	// policing is no longer this guard's job.
	if lowerTool == "report_vulnerability" {
		rawTarget := strings.TrimSpace(toolArgs["target"])
		rawEndpoint := strings.TrimSpace(toolArgs["endpoint"])
		for _, raw := range []string{rawTarget, rawEndpoint} {
			if raw == "" {
				continue
			}
			if scopeguard.IsLocalOrListener(a.localGuard, raw) {
				return true, fmt.Sprintf(
					"report_vulnerability target/endpoint %q points at the operator's machine or local network. "+
						"Refusing to probe localhost / RFC1918 / the dashboard's "+
						"listener from a Gated_Tool.", raw,
				)
			}
		}
	}

	return false, ""
}

// extractHostsFromArgs scans every value in toolArgs for URL/host
// tokens and returns the lowercased hostnames found. Tokens with no
// host are dropped. Used by shouldBlockForOutOfScope.
func extractHostsFromArgs(toolArgs map[string]string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, raw := range toolArgs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		// LLM tool arguments are already capped at 32 KB upstream
		// before reaching this guard, so no per-value truncation is
		// performed here. The tokenizer runs over the raw value.
		for _, span := range extractEmbeddedURLs(raw) {
			h := extractHostFromTokenForScope(span)
			if h == "" || seen[h] {
				continue
			}
			seen[h] = true
			out = append(out, h)
		}
		for _, tok := range scopeHostTokenSplit(raw) {
			h := extractHostFromTokenForScope(tok)
			if h == "" || seen[h] {
				continue
			}
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

// scopeHostTokenSplit splits a free-form string into tokens that are
// candidates for host extraction. Splits on whitespace and common
// shell metacharacters so URLs inside curl/python invocations are
// still found. The separator set is owned by scopeTokenSeparator so
// extractEmbeddedURLs and the tokenizer pass agree on token edges.
func scopeHostTokenSplit(s string) []string {
	return strings.FieldsFunc(s, scopeTokenSeparator)
}

// extractHostFromTokenForScope pulls a hostname out of a token, or
// returns "" if the token is not host-shaped. Accepts:
//
//   - http(s)://host[:port]/path
//   - host:port
//   - bare host (must contain a dot or be a literal IP)
//   - [ipv6]
func extractHostFromTokenForScope(token string) string {
	token = strings.TrimSpace(token)
	if token == "" {
		return ""
	}
	// Strip trailing punctuation, but NOT brackets — `[ipv6]:port`
	// needs them preserved for net.SplitHostPort to recognize the
	// shape.
	token = strings.Trim(token, ".,;:?!(){}\"'`<>")

	if strings.Contains(token, "://") {
		if u, err := url.Parse(token); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}

	if h, _, err := net.SplitHostPort(token); err == nil && h != "" {
		// SplitHostPort keeps brackets around the host for [ipv6]:port,
		// so peel them and accept the inner IP literal.
		h = strings.TrimPrefix(h, "[")
		h = strings.TrimSuffix(h, "]")
		return strings.ToLower(h)
	}

	if ip := net.ParseIP(token); ip != nil {
		return strings.ToLower(token)
	}
	if strings.HasPrefix(token, "[") && strings.HasSuffix(token, "]") {
		inner := token[1 : len(token)-1]
		if net.ParseIP(inner) != nil {
			return strings.ToLower(inner)
		}
	}
	if strings.Contains(token, ".") && !strings.ContainsAny(token, " /\\") {
		if strings.HasPrefix(token, "./") || strings.HasPrefix(token, "../") || strings.HasPrefix(token, "/") {
			return ""
		}
		if isVersionLike(token) {
			return ""
		}
		// Filter file-name shaped tokens (notes.json, scan.txt,
		// recon.csv) so local artifact analysis isn't blocked.
		if looksLikeFilename(token) {
			return ""
		}
		return strings.ToLower(token)
	}
	return ""
}

// looksLikeFilename returns true when token has the shape <name>.<ext>
// with a recognized extension. Used by extractHostFromTokenForScope to
// avoid treating filenames as hostnames. The extension list is short
// — TLDs that overlap with extensions (e.g. ".sh" for Saint Helena)
// are uncommon and real URLs usually have at least one label before
// the TLD anyway.
func looksLikeFilename(token string) bool {
	idx := strings.LastIndex(token, ".")
	if idx <= 0 || idx == len(token)-1 {
		return false
	}
	ext := strings.ToLower(token[idx+1:])
	switch ext {
	case "txt", "json", "csv", "log", "yaml", "yml", "xml", "html", "htm",
		"md", "sh", "py", "js", "ts", "tsx", "jsx", "go", "rs", "rb",
		"php", "java", "cpp", "tar", "gz", "zip", "tgz",
		"pdf", "png", "jpg", "jpeg", "gif", "svg", "webp", "ico",
		"sql", "db", "sqlite", "pem", "key", "crt", "pcap", "har":
		return true
	}
	return false
}

// isVersionLike returns true for strings that are entirely digits +
// dots ("1.2.3", "10.0", "v1.0.0"). Used by
// extractHostFromTokenForScope to skip CLI version arguments.
func isVersionLike(s string) bool {
	s = strings.TrimPrefix(s, "v")
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r == '.' || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return strings.Contains(s, ".")
}

// extractEmbeddedURLs scans s for case-insensitive "http://" and
// "https://" substrings and returns each contiguous URL span. Each
// span starts at a scheme-prefix occurrence and ends at the first
// scopeHostTokenSplit separator rune or the end of s, whichever
// comes first. The helper lets the host-extraction path see URLs
// embedded inside query-parameter redirects, userinfo wrappers, and
// other key=value forms before scopeHostTokenSplit's separator pass
// runs over the same value. When a span cannot be parsed as a URL
// later, extractHostFromTokenForScope drops it silently and the
// separator pass still recovers any bare host.
func extractEmbeddedURLs(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	n := len(s)
	for i := 0; i < n; {
		prefixLen := 0
		switch {
		case i+7 <= n && strings.EqualFold(s[i:i+7], "http://"):
			prefixLen = 7
		case i+8 <= n && strings.EqualFold(s[i:i+8], "https://"):
			prefixLen = 8
		}
		if prefixLen == 0 {
			i++
			continue
		}
		end := i + prefixLen
	span:
		for end < n {
			r, size := utf8.DecodeRuneInString(s[end:])
			if size == 0 {
				size = 1
			}
			if scopeTokenSeparator(r) {
				break span
			}
			end += size
		}
		out = append(out, s[i:end])
		i = end
	}
	return out
}

// scopeTokenSeparator reports whether r is one of the runes
// scopeHostTokenSplit treats as a token boundary. Kept in lockstep
// with that function's switch so the URL sweep and the separator-pass
// tokenizer agree on token edges.
func scopeTokenSeparator(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\r',
		'"', '\'', '`',
		'(', ')', '{', '}', '[', ']',
		',', ';', '|', '&', '<', '>',
		'=', '?', '#', '@':
		return true
	}
	return false
}

func passivePolicyBlockReason(passiveScan bool) string {
	if passiveScan {
		return "Passive scanning is enabled, so direct target access and active probes are blocked. Use web_search, public passive datasets, existing notes, or already collected artifacts instead."
	}
	return "Passive reconnaissance is enabled for this phase, so direct target access and active recon probes are blocked. Use web_search, public passive datasets, existing notes, or already collected artifacts instead."
}

func referencesActivityTarget(text string, hosts []string) bool {
	for _, host := range hosts {
		if host == "" {
			continue
		}
		if strings.Contains(text, host) {
			return true
		}
	}
	return false
}

func isAllowedLocalArtifactAnalysis(toolName string, toolArgs map[string]string) bool {
	switch toolName {
	case "terminal_execute":
		cmd := strings.TrimSpace(strings.ToLower(toolArgs["command"]))
		if cmd == "" {
			return false
		}
		if containsActiveAccessPattern(cmd) || containsPassiveLookupBreaker(cmd) {
			return false
		}
		readOnlyPrefixes := []string{
			"cat ", "grep ", "egrep ", "fgrep ", "rg ", "jq ", "sed ", "awk ",
			"sort ", "uniq ", "wc ", "head ", "tail ", "cut ", "tr ", "find ",
			"ls ", "stat ", "file ",
		}
		for _, prefix := range readOnlyPrefixes {
			if strings.HasPrefix(cmd, prefix) {
				return true
			}
		}
		return false
	case "python_action":
		code := strings.ToLower(toolArgs["code"] + " " + toolArgs["script"])
		if code == "" || containsActiveAccessPattern(code) {
			return false
		}
		networkMarkers := []string{"requests", "urllib", "http.client", "socket", "subprocess", "os.system", "popen("}
		for _, marker := range networkMarkers {
			if strings.Contains(code, marker) {
				return false
			}
		}
		return strings.Contains(code, "open(") || strings.Contains(code, "pathlib") || strings.Contains(code, "json.load")
	default:
		return false
	}
}

func isAllowedPassiveLookup(text string, hosts []string) bool {
	passiveSources := []string{
		"crt.sh", "web.archive.org", "dns.bufferover.run", "urlscan.io",
		"otx.alienvault.com", "alienvault.com", "censys.io", "shodan.io",
		"rapiddns.io", "certspotter.com", "securitytrails.com", "virustotal.com",
		"github.com", "google.com/search", "bing.com/search",
	}
	for _, source := range passiveSources {
		if strings.Contains(text, source) && !containsDirectTargetURL(text, hosts) && !containsPassiveLookupBreaker(text) {
			return true
		}
	}
	if strings.Contains(text, "subfinder ") || strings.Contains(text, " subfinder") ||
		strings.Contains(text, "assetfinder ") || strings.Contains(text, " assetfinder") ||
		strings.Contains(text, "findomain ") || strings.Contains(text, " findomain") ||
		strings.Contains(text, "amass enum -passive") {
		blockers := []string{" -active", " dnsx", " httpx", " nmap", " naabu", " masscan", " puredns", " shuffledns"}
		for _, blocker := range blockers {
			if strings.Contains(text, blocker) {
				return false
			}
		}
		return true
	}
	return false
}

func containsPassiveLookupBreaker(text string) bool {
	breakers := []string{
		"nmap", "masscan", "naabu", "httpx", "ffuf", "gobuster", "feroxbuster",
		"dirsearch", "katana", "gospider", "nuclei", "sqlmap", "dalfox", "nikto",
		"wpscan", "whatweb", "dnsx", "massdns", "puredns", "shuffledns",
	}
	for _, breaker := range breakers {
		if strings.Contains(text, breaker) {
			return true
		}
	}
	return false
}

func containsDirectTargetURL(text string, hosts []string) bool {
	for _, host := range hosts {
		if host == "" {
			continue
		}
		if strings.Contains(text, "http://"+host) || strings.Contains(text, "https://"+host) ||
			strings.Contains(text, "http://www."+host) || strings.Contains(text, "https://www."+host) {
			return true
		}
	}
	return false
}

func containsActiveAccessPattern(text string) bool {
	patterns := []string{
		"browser_action", "page_agent",
		"curl ", " wget ", "httpx", "nmap", "masscan", "naabu",
		"ffuf", "gobuster", "feroxbuster", "dirsearch", "katana", "gospider", "hakrawler",
		"nuclei", "sqlmap", "dalfox", "nikto", "wpscan", "joomscan", "whatweb", "wafw00f",
		"dnsx", "massdns", "puredns", "shuffledns", " dig ", " host ", "nslookup",
		"ping ", "traceroute", "openssl s_client", " nc ", "netcat", "telnet ",
		"<script", "alert(", "sleep(", "pg_sleep", "waitfor delay", "../etc/passwd", "/etc/passwd",
		"169.254.169.254", "burp collaborator",
	}
	padded := " " + text + " "
	for _, pattern := range patterns {
		if strings.Contains(padded, pattern) {
			return true
		}
	}
	return false
}


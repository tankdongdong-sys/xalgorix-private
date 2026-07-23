// Package agent — findings_extractor.go
// S5-1: Inter-tool shared scan state.
//
// ExtractFindings parses tool output and populates the shared Findings store
// in ScanContext. This allows tools to benefit from each other's discoveries
// — e.g. the agent loop injects a findings digest periodically so the LLM
// knows what has been discovered without re-running commands.
package agent

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/scanctx"
)

// ── Regex patterns for extracting findings from raw tool output ──────────────

// nmap port line: "22/tcp   open  ssh" or "80/tcp   open  http    nginx"
var nmapPortRe = regexp.MustCompile(`(?m)^\s*(\d{1,5})/(tcp|udp)\s+open\s+(\S+)`)

// subfinder/dnsx host line: "sub.example.com" or "sub.example.com\tA\t1.2.3.4"
var hostLineRe = regexp.MustCompile(`(?m)^([a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)+)$`)

// httpx endpoint: "http://target:80" or "https://target.com" (at line start)
var httpxEndpointRe = regexp.MustCompile(`(?m)^(https?://[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+)`)

// httpx tech: "http://target [200] [nginx, PHP, WordPress]"
var httpxTechRe = regexp.MustCompile(`\[((?:[^,\]]+,?\s*)+)\]`)

// ffuf/gobuster discovered path: "200      12l     34w    567c /admin"
var ffufPathRe = regexp.MustCompile(`(?m)^\s*\d+\s+\d+l?\s+\d+w?\s+\d+c?\s+(/\S+)`)

// kiterunner (kite) output: "GET https://target/api/v1/users 200 [14B]" or "POST /api/v1/login 401"
var kiterunnerRouteRe = regexp.MustCompile(`(?m)^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(https?://\S+|/\S+)\s+(\d{3})`)

// LinkFinder output: discovered URL paths (relative or absolute)
var linkfinderPathRe = regexp.MustCompile(`(?m)(?:^|\s)(/[a-zA-Z0-9_\-/]+(?:\.[a-zA-Z0-9]+)?(?:\?[^\s"']*)?)(?:\s|$)`)

// SecretFinder output: "[SECRET] ... | KEY_NAME: value" or "https://... | api_key: xxxx"
var secretFinderRe = regexp.MustCompile(`(?im)(?:\[SECRET\]|\[[A-Z_]+\]).*\|\s*([a-zA-Z_]+(?:_?key|_?token|_?secret|_?password|_?auth|_?api|_?credential)[a-zA-Z_]*)\s*[:=]\s*(\S+)`)

// WAF detection patterns
var wafPatterns = map[string][]string{
	// ── Overseas WAFs ──
	"Cloudflare": {"cloudflare", "cf-ray", "cf-"},
	"Akamai":     {"akamai", "akamai-"},
	"Sucuri":     {"sucuri", "x-sucuri"},
	"Imperva":    {"incapsula", "incap_ses", "imperva"},
	"AWS WAF":    {"aws waf", "x-amzn-waf"},
	"Azure FD":   {"azure front door", "x-azure-ref"},
	"ModSecurity": {"mod_security", "modsecurity"},
	// ── Chinese domestic WAFs ──
	"Alibaba Cloud WAF":   {"aliyun", "alicloud", "x-aliyun", "x-acs"},
	"Tencent Cloud WAF":   {"tencent", "x-tencent", "x-ctcdn", "cdn-tencent"},
	"Huawei Cloud WAF":    {"huawei", "x-huawei", "hwcloud"},
	"SafeLine (Chaitin)":  {"safeline", "chaitin", "x-safeline", "ray-id"},
	"ChinaNetCenter CDN":  {"wangsu", "wscdn", "x-cache-ws", "chinanetcenter"},
	"DJBH WAF":            {"dbappsecurity", "djbh", "x-djbh-waf"},
	"Nsfocus WAF":         {"nsfocus", "x-nsfocus", "nsfocus_waf"},
	"Qianxin WAF":         {"qianxin", "qax", "x-qax", "safedog"},
	"Sangfor WAF":         {"sangfor", "x-sangfor", "sfn"},
	"Knownsec WAF":        {"knownsec", "ks-waf", "x-ks-waf"},
}

// ── ExtractFindings ──────────────────────────────────────────────────────────

// ExtractFindings parses tool output and populates the shared Findings store
// in the given ScanContext. It is called after every tool execution in the
// agent loop.
//
// Parameters:
//   - scanCtx: the active scan context (nil = no-op)
//   - toolName: which tool produced the output
//   - args: tool arguments (used to identify command type for terminal_execute)
//   - output: the tool's stdout
//   - errMsg: the tool's error output (also scanned for WAF signals)
func ExtractFindings(scanCtx *scanctx.ScanContext, toolName string, args map[string]string, output, errMsg string) {
	if scanCtx == nil || scanCtx.Findings == nil {
		return
	}

	f := scanCtx.Findings
	combined := output
	if errMsg != "" {
		combined += "\n" + errMsg
	}
	combinedLower := strings.ToLower(combined)

	// ── WAF detection (from any tool output) ──
	for wafName, patterns := range wafPatterns {
		for _, p := range patterns {
			if strings.Contains(combinedLower, p) {
				f.SetWAF(wafName)
				break
			}
		}
	}

	// ── Extract based on tool type ──
	switch toolName {
	case "terminal_execute":
		cmd := strings.ToLower(args["command"])
		extractFromTerminal(f, cmd, output, combinedLower)

	case "httpclient":
		// Extract tech from HTTP response headers
		extractTechFromHTTP(f, combinedLower)

	case "sub_agent":
		// S4-3: Sub-agent results may contain output from any tool,
		// so we apply all extraction patterns without command filtering.
		extractFromSubAgentResults(f, output, combinedLower)
	}
}

// extractFromTerminal parses terminal command output for findings.
func extractFromTerminal(f *scanctx.Findings, cmd, output, combinedLower string) {
	// ── nmap output: extract open ports ──
	if strings.Contains(cmd, "nmap") {
		for _, m := range nmapPortRe.FindAllStringSubmatch(output, -1) {
			if len(m) >= 4 {
				port, _ := strconv.Atoi(m[1])
				service := m[3]
				f.AddPort(port, service)

				// Also derive endpoints for HTTP services
				if service == "http" || service == "http-alt" {
					f.AddEndpoint(fmt.Sprintf("http://localhost:%d", port))
				} else if service == "https" || service == "ssl" || service == "https-alt" {
					f.AddEndpoint(fmt.Sprintf("https://localhost:%d", port))
				}
			}
		}
	}

	// ── subfinder/dnsx/amass output: extract hosts ──
	if strings.Contains(cmd, "subfinder") || strings.Contains(cmd, "dnsx") ||
		strings.Contains(cmd, "amass") || strings.Contains(cmd, "assetfinder") ||
		strings.Contains(cmd, "crt.sh") || strings.Contains(cmd, "findomain") {
		for _, m := range hostLineRe.FindAllStringSubmatch(output, -1) {
			if len(m) >= 2 {
				host := strings.TrimSpace(m[1])
				// Filter out obvious noise (IP-only lines, single words)
				if strings.Contains(host, ".") && len(host) > 4 {
					f.AddHost(host)
				}
			}
		}
	}

	// ── httpx/whatweb/wappalyzer output: extract endpoints + tech ──
	if strings.Contains(cmd, "httpx") {
		// Extract endpoints
		for _, m := range httpxEndpointRe.FindAllStringSubmatch(output, -1) {
			if len(m) >= 2 {
				f.AddEndpoint(strings.TrimSpace(m[1]))
			}
		}
	}

	if strings.Contains(cmd, "whatweb") || strings.Contains(cmd, "wappalyzer") ||
		strings.Contains(cmd, "httpx") {
		// Extract tech from bracket notation: [nginx, PHP, WordPress]
		for _, m := range httpxTechRe.FindAllStringSubmatch(output, -1) {
			if len(m) >= 2 {
				techs := strings.Split(m[1], ",")
				for _, t := range techs {
					t = strings.TrimSpace(strings.ToLower(t))
					if t != "" && len(t) < 30 {
						f.AddTech(t)
					}
				}
			}
		}
	}

	// ── wafw00f output: extract WAF name ──
	if strings.Contains(cmd, "wafw00f") {
		// "is behind Cloudflare" or "WAF: Cloudflare"
		wafNameRe := regexp.MustCompile(`(?i)(?:is behind|waf:?\s*)\s*([A-Za-z0-9 .\-]+?)(?:\s*$|\s*\n|[,\.])`)
		for _, m := range wafNameRe.FindAllStringSubmatch(output, -1) {
			if len(m) >= 2 {
				f.SetWAF(strings.TrimSpace(m[1]))
			}
		}
	}

	// ── ffuf/gobuster/dirsearch output: extract paths ──
	if strings.Contains(cmd, "ffuf") || strings.Contains(cmd, "gobuster") ||
		strings.Contains(cmd, "dirsearch") || strings.Contains(cmd, "feroxbuster") {
		for _, m := range ffufPathRe.FindAllStringSubmatch(output, -1) {
			if len(m) >= 2 {
				f.AddPath(strings.TrimSpace(m[1]))
			}
		}
	}

	// ── curl headers: extract tech from X-Powered-By, Server headers ──
	if strings.Contains(cmd, "curl") {
		extractTechFromHTTP(f, combinedLower)
	}

	// ── Kiterunner (kite) output: extract API routes + endpoints ──
	if strings.Contains(cmd, "kite") || strings.Contains(cmd, "kiterunner") {
		for _, m := range kiterunnerRouteRe.FindAllStringSubmatch(output, -1) {
			if len(m) >= 3 {
				path := strings.TrimSpace(m[2])
				if strings.HasPrefix(path, "/") {
					f.AddPath(path)
				} else if strings.HasPrefix(path, "http") {
					f.AddEndpoint(path)
					// Also extract path portion
					if u, err := url.Parse(path); err == nil && u.Path != "" && u.Path != "/" {
						f.AddPath(u.Path)
					}
				}
			}
		}
	}

	// ── LinkFinder output: extract discovered endpoints/paths ──
	if strings.Contains(cmd, "linkfinder") {
		for _, m := range linkfinderPathRe.FindAllStringSubmatch(output, -1) {
			if len(m) >= 2 {
				path := strings.TrimSpace(m[1])
				if len(path) > 3 && !strings.HasPrefix(path, "//") {
					f.AddPath(path)
				}
			}
		}
	}

	// ── SecretFinder output: extract discovered secrets ──
	if strings.Contains(cmd, "secretfinder") {
		for _, m := range secretFinderRe.FindAllStringSubmatch(output, -1) {
			if len(m) >= 3 {
				// Store as tech flag for tracking, the LLM will see it in output
				f.AddTech("js-secrets-found")
			}
		}
	}

	// ── Chinese domestic asset search engine output parsing ──
	// Fofa: output contains "host","ip","port" JSON lines
	if strings.Contains(cmd, "fofa") {
		// Extract hosts from Fofa results (URLs or IPs)
		for _, m := range httpxEndpointRe.FindAllStringSubmatch(output, -1) {
			if len(m) >= 2 {
				f.AddEndpoint(strings.TrimSpace(m[1]))
			}
		}
		for _, m := range hostLineRe.FindAllStringSubmatch(output, -1) {
			if len(m) >= 2 {
				host := strings.TrimSpace(m[1])
				if strings.Contains(host, ".") && len(host) > 4 {
					f.AddHost(host)
				}
			}
		}
	}

	// Hunter (奇安信): similar pattern
	if strings.Contains(cmd, "hunter") {
		for _, m := range httpxEndpointRe.FindAllStringSubmatch(output, -1) {
			if len(m) >= 2 {
				f.AddEndpoint(strings.TrimSpace(m[1]))
			}
		}
	}

	// Quake (360): similar pattern
	if strings.Contains(cmd, "quake") {
		for _, m := range httpxEndpointRe.FindAllStringSubmatch(output, -1) {
			if len(m) >= 2 {
				f.AddEndpoint(strings.TrimSpace(m[1]))
			}
		}
	}

	// ZoomEye: similar pattern
	if strings.Contains(cmd, "zoomeye") {
		for _, m := range httpxEndpointRe.FindAllStringSubmatch(output, -1) {
			if len(m) >= 2 {
				f.AddEndpoint(strings.TrimSpace(m[1]))
			}
		}
	}

	// ── Chinese domestic tool output parsing ──
	// xray: produces JSON with "url" and "plugin" fields
	if strings.Contains(cmd, "xray") {
		for _, m := range httpxEndpointRe.FindAllStringSubmatch(output, -1) {
			if len(m) >= 2 {
				f.AddEndpoint(strings.TrimSpace(m[1]))
			}
		}
	}

	// fscan: output contains "Alive" or "Open" scan results
	if strings.Contains(cmd, "fscan") {
		for _, m := range nmapPortRe.FindAllStringSubmatch(output, -1) {
			if len(m) >= 4 {
				port, _ := strconv.Atoi(m[1])
				f.AddPort(port, m[3])
			}
		}
	}

	// EHole: fingerprint output contains "[+]" tech markers
	if strings.Contains(cmd, "ehole") {
		// EHole output format: [+] http://target 200 title [fingerprint]
		for _, m := range httpxEndpointRe.FindAllStringSubmatch(output, -1) {
			if len(m) >= 2 {
				f.AddEndpoint(strings.TrimSpace(m[1]))
			}
		}
	}

	// ── Chinese sensitive data pattern detection (from any output) ──
	// These are critical for domestic compliance and data breach detection

	// 统一社会信用代码: 18 chars, starts with digit+letter pattern
	chinaCreditCodeRe := regexp.MustCompile(`[0-9A-Z]{18}`)
	for _, m := range chinaCreditCodeRe.FindAllStringSubmatch(output, -1) {
		if len(m) >= 2 && len(m[1]) == 18 {
			f.AddTech("china-credit-code-exposed")
		}
	}

	// 身份证号: 18 digits (last char can be X)
	chinaIDRe := regexp.MustCompile(`[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx]`)
	if chinaIDRe.MatchString(output) {
		f.AddTech("china-id-exposed")
	}

	// 云 AccessKey (Alibaba LTAI, Tencent AKID)
	if regexp.MustCompile(`LTAI[A-Za-z0-9]{12,20}`).MatchString(output) {
		f.AddTech("aliyun-ak-exposed")
	}
	if regexp.MustCompile(`AKID[A-Za-z0-9]{24,36}`).MatchString(output) {
		f.AddTech("tencent-ak-exposed")
	}
}

// extractFromSubAgentResults applies all extraction patterns to sub-agent
// result text. Since sub-agent results may contain output from various tools
// (nmap, subfinder, httpx, etc.), we try all pattern matchers without
// command-based filtering.
func extractFromSubAgentResults(f *scanctx.Findings, output, combinedLower string) {
	// ── nmap-style port patterns ──
	for _, m := range nmapPortRe.FindAllStringSubmatch(output, -1) {
		if len(m) >= 4 {
			port, _ := strconv.Atoi(m[1])
			service := m[3]
			f.AddPort(port, service)
			if service == "http" || service == "http-alt" {
				f.AddEndpoint(fmt.Sprintf("http://localhost:%d", port))
			} else if service == "https" || service == "ssl" || service == "https-alt" {
				f.AddEndpoint(fmt.Sprintf("https://localhost:%d", port))
			}
		}
	}

	// ── Host/subdomain patterns ──
	for _, m := range hostLineRe.FindAllStringSubmatch(output, -1) {
		if len(m) >= 2 {
			host := strings.TrimSpace(m[1])
			if strings.Contains(host, ".") && len(host) > 4 {
				f.AddHost(host)
			}
		}
	}

	// ── httpx endpoint patterns ──
	for _, m := range httpxEndpointRe.FindAllStringSubmatch(output, -1) {
		if len(m) >= 2 {
			f.AddEndpoint(strings.TrimSpace(m[1]))
		}
	}

	// ── Tech stack patterns (bracket notation: [nginx, PHP]) ──
	for _, m := range httpxTechRe.FindAllStringSubmatch(output, -1) {
		if len(m) >= 2 {
			techs := strings.Split(m[1], ",")
			for _, t := range techs {
				t = strings.TrimSpace(strings.ToLower(t))
				if t != "" && len(t) < 30 {
					f.AddTech(t)
				}
			}
		}
	}

	// ── ffuf/gobuster path patterns ──
	for _, m := range ffufPathRe.FindAllStringSubmatch(output, -1) {
		if len(m) >= 2 {
			f.AddPath(strings.TrimSpace(m[1]))
		}
	}

	// ── Kiterunner API route patterns ──
	for _, m := range kiterunnerRouteRe.FindAllStringSubmatch(output, -1) {
		if len(m) >= 3 {
			path := strings.TrimSpace(m[2])
			if strings.HasPrefix(path, "/") {
				f.AddPath(path)
			} else if strings.HasPrefix(path, "http") {
				f.AddEndpoint(path)
				if u, err := url.Parse(path); err == nil && u.Path != "" && u.Path != "/" {
					f.AddPath(u.Path)
				}
			}
		}
	}

	// ── LinkFinder path patterns ──
	for _, m := range linkfinderPathRe.FindAllStringSubmatch(output, -1) {
		if len(m) >= 2 {
			path := strings.TrimSpace(m[1])
			if len(path) > 3 && !strings.HasPrefix(path, "//") {
				f.AddPath(path)
			}
		}
	}

	// ── SecretFinder secret detection ──
	for _, m := range secretFinderRe.FindAllStringSubmatch(output, -1) {
		if len(m) >= 3 {
			f.AddTech("js-secrets-found")
		}
	}

	// ── HTTP header-based tech detection ──
	extractTechFromHTTP(f, combinedLower)
}

// extractTechFromHTTP parses HTTP response headers for technology indicators.
func extractTechFromHTTP(f *scanctx.Findings, lowerOutput string) {
	// X-Powered-By: PHP/7.4 → "php"
	if strings.Contains(lowerOutput, "x-powered-by: php") || strings.Contains(lowerOutput, "phpsessid") {
		f.AddTech("php")
	}
	if strings.Contains(lowerOutput, "x-powered-by: express") || strings.Contains(lowerOutput, "connect.sid") {
		f.AddTech("nodejs")
	}
	if strings.Contains(lowerOutput, "x-powered-by: servlet") || strings.Contains(lowerOutput, "jsessionid") {
		f.AddTech("java")
	}
	if strings.Contains(lowerOutput, "x-powered-by: asp.net") || strings.Contains(lowerOutput, "x-aspnet") {
		f.AddTech("aspnet")
	}
	if strings.Contains(lowerOutput, "x-powered-by: flask") || strings.Contains(lowerOutput, "csrfmiddlewaretoken") {
		f.AddTech("python")
	}

	// Server header
	serverTechs := map[string]string{
		"nginx":         "nginx",
		"apache":        "apache",
		"iis":           "iis",
		"tomcat":        "tomcat",
		"jetty":         "jetty",
		"gunicorn":      "python",
		"werkzeug":      "python",
		"next.js":       "nodejs",
		"cloudflare":    "cloudflare",
		// Chinese server headers
		"tengine":       "tengine",
		"openresty":     "openresty",
		"resin":         "resin",
	}
	for signal, tech := range serverTechs {
		if strings.Contains(lowerOutput, "server: "+signal) || strings.Contains(lowerOutput, "server: "+signal+"/") {
			f.AddTech(tech)
		}
	}

	// Framework-specific signals
	if strings.Contains(lowerOutput, "wordpress") || strings.Contains(lowerOutput, "wp-content") {
		f.AddTech("wordpress")
	}
	if strings.Contains(lowerOutput, "laravel") {
		f.AddTech("laravel")
	}
	if strings.Contains(lowerOutput, "django") {
		f.AddTech("django")
	}
	if strings.Contains(lowerOutput, "flask") {
		f.AddTech("flask")
	}
	if strings.Contains(lowerOutput, "spring") {
		f.AddTech("spring")
	}
	if strings.Contains(lowerOutput, "graphql") || strings.Contains(lowerOutput, "__schema") {
		f.AddTech("graphql")
	}
	if strings.Contains(lowerOutput, "firebase") || strings.Contains(lowerOutput, "firebaseapp") {
		f.AddTech("firebase")
	}

	// ── Chinese domestic framework fingerprint detection ──

	// Apache Shiro: rememberMe cookie is the definitive signal
	if strings.Contains(lowerOutput, "rememberme") || strings.Contains(lowerOutput, "remember_me") {
		f.AddTech("shiro")
	}
	// Shiro also sets Set-Cookie: deleteMe on failed auth
	if strings.Contains(lowerOutput, "deleteme") && strings.Contains(lowerOutput, "set-cookie") {
		f.AddTech("shiro")
	}

	// fastjson: Content-Type contains "application/json" + specific error messages
	// fastjson autoType error: "autoType is not support"
	if strings.Contains(lowerOutput, "autotype is not support") ||
		strings.Contains(lowerOutput, "autoType is not support") ||
		strings.Contains(lowerOutput, "com.alibaba.fastjson") {
		f.AddTech("fastjson")
	}

	// ThinkPHP: X-Powered-By: ThinkPHP, or session cookie prefix, or debug page
	if strings.Contains(lowerOutput, "thinkphp") ||
		strings.Contains(lowerOutput, "x-powered-by: thinkphp") ||
		strings.Contains(lowerOutput, "think_template") ||
		strings.Contains(lowerOutput, "_think_") {
		f.AddTech("thinkphp")
	}

	// WebLogic: Server: WebLogic, or specific headers
	if strings.Contains(lowerOutput, "weblogic") ||
		strings.Contains(lowerOutput, "x-powered-by: weblogic") ||
		strings.Contains(lowerOutput, "x-weblogic") {
		f.AddTech("weblogic")
	}

	// Tongda OA (通达OA): specific cookie/header patterns
	if strings.Contains(lowerOutput, "td_oa") ||
		strings.Contains(lowerOutput, "tongda") ||
		strings.Contains(lowerOutput, "x-tongda") {
		f.AddTech("tongda-oa")
	}

	// Zhiyuan OA (致远OA): specific patterns
	if strings.Contains(lowerOutput, "zhiyuan") ||
		strings.Contains(lowerOutput, "seeyon") ||
		strings.Contains(lowerOutput, "x-seeyon") {
		f.AddTech("zhiyuan-oa")
	}

	// Landray OA (蓝凌OA): specific patterns
	if strings.Contains(lowerOutput, "landray") ||
		strings.Contains(lowerOutput, "lk_oa") ||
		strings.Contains(lowerOutput, "ekp") {
		f.AddTech("landray-oa")
	}

	// UFIDA/Yonyou OA (用友OA): specific patterns
	if strings.Contains(lowerOutput, "yonyou") ||
		strings.Contains(lowerOutput, "ufida") ||
		strings.Contains(lowerOutput, "nc_cloud") ||
		strings.Contains(lowerOutput, "u8cloud") {
		f.AddTech("yonyou-oa")
	}

	// JeecgBoot: popular Chinese low-code platform
	if strings.Contains(lowerOutput, "jeecg") ||
		strings.Contains(lowerOutput, "x-access-token") && strings.Contains(lowerOutput, "jeecg") {
		f.AddTech("jeecgboot")
	}

	// Chinese sensitive data patterns (for findings tracking)
	// 统一社会信用代码: 18-digit alphanumeric starting with specific patterns
	// 身份证号: 18-digit starting with area code
	// These are detected via regex in terminal output, not HTTP headers
	// (handled in extractFromTerminal via Chinese sensitive data regexes below)
}

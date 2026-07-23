// Package web provides the Xalgorix web UI server.
package web

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"time"
	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/proxy"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

// handleHttpProxyRequest proxies an HTTP request through the server, respecting
// the global proxy configuration and TLS settings. Used by the WebUI's built-in
// HTTP Request Panel for one-click vulnerability verification.
// POST /api/proxy/send-http-request
func (s *Server) handleHttpProxyRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}

	var req HttpProxyRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.Header().Set("Content-Type", contentTypeJSON)
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(HttpProxyResponse{Error: "invalid request body"})
			return
		}
	}

	if req.URL == "" {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(HttpProxyResponse{Error: "url is required"})
		return
	}

	if !strings.HasPrefix(req.URL, "http://") && !strings.HasPrefix(req.URL, "https://") {
		req.URL = "https://" + req.URL
	}

	// SSRF protection: block requests to the operator's own machine
	// (loopback, self-listener, local interface IPs), private/RFC1918
	// networks, link-local addresses, and cloud metadata endpoints.
	// The HTTP proxy endpoint does not have the Agent's scope guard,
	// so it must enforce stricter network-level boundaries.
	if s.isBlockedTarget(req.URL) {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(HttpProxyResponse{Error: "target is blocked: requests to local/internal addresses are not allowed through the proxy"})
		return
	}
	if isPrivateOrMetadataURL(req.URL) {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(HttpProxyResponse{Error: "target is blocked: requests to private IPs (RFC1918), link-local, or cloud metadata endpoints are not allowed through the proxy"})
		return
	}

	if req.Method == "" {
		req.Method = "GET"
	}
	if !allowedHTTPMethods[req.Method] {
		validationError(w, fmt.Sprintf("HTTP method %q not allowed (blocked: CONNECT, TRACE)", req.Method))
		return
	}

	timeout := proxyDefaultTimeoutSec
	if req.Timeout > 0 {
		timeout = req.Timeout
		if timeout > proxyMaxTimeoutSec {
			timeout = proxyMaxTimeoutSec
		}
	}

	followRedirects := true
	if req.FollowRedirects != nil {
		followRedirects = *req.FollowRedirects
	}

	var bodyReader io.Reader
	if req.Body != "" {
		bodyReader = strings.NewReader(req.Body)
	}

	parsedURL, err := url.Parse(req.URL)
	if err != nil {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(HttpProxyResponse{Error: "invalid url: " + err.Error()})
		return
	}

	httpReq, err := http.NewRequest(req.Method, parsedURL.String(), bodyReader)
	if err != nil {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(HttpProxyResponse{Error: "failed to create request: " + err.Error()})
		return
	}

	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}
	if httpReq.Header.Get("User-Agent") == "" {
		httpReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	}

	client, clErr := proxy.GetClient()
	if clErr != nil {
		// Fallback to default client
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: config.Get().TLSSkipVerify} //nolint:gosec
		client = &http.Client{Transport: tr, Timeout: time.Duration(timeout) * time.Second}
	}

	if !followRedirects {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	start := time.Now()
	resp, err := client.Do(httpReq)
	if err != nil {
		w.Header().Set("Content-Type", contentTypeJSON)
		json.NewEncoder(w).Encode(HttpProxyResponse{Error: "request failed: " + err.Error()})
		return
	}
	defer resp.Body.Close()

	elapsed := time.Since(start)

	const maxBody = proxyMaxResponseBodyBytes
	respBodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		w.Header().Set("Content-Type", contentTypeJSON)
		json.NewEncoder(w).Encode(HttpProxyResponse{Error: "failed to read response: " + err.Error()})
		return
	}

	truncated := len(respBodyBytes) > maxBody
	bodySize := len(respBodyBytes)
	if truncated {
		respBodyBytes = respBodyBytes[:maxBody]
	}

	respHeaders := make(map[string]string)
	for k, vals := range resp.Header {
		if len(vals) > 0 {
			respHeaders[k] = vals[0]
		}
	}

	w.Header().Set("Content-Type", contentTypeJSON)
	json.NewEncoder(w).Encode(HttpProxyResponse{
		StatusCode:  resp.StatusCode,
		StatusText:  resp.Status,
		Headers:     respHeaders,
		Body:        string(respBodyBytes),
		ElapsedMs:   float64(elapsed.Microseconds()) / 1000,
		Truncated:   truncated,
		BodySize:    bodySize,
		ContentType: resp.Header.Get("Content-Type"),
	})
}

// handleCurlParse parses a curl command string and returns the HTTP request components.
// POST /api/proxy/parse-curl
func (s *Server) handleCurlParse(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}

	var req CurlParseRequest
	if r.Body != nil {
		json.NewDecoder(r.Body).Decode(&req)
	}

	if req.CurlCommand == "" {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(CurlParseResponse{Error: "curl_command is required"})
		return
	}

	result := parseCurlCommand(req.CurlCommand)
	w.Header().Set("Content-Type", contentTypeJSON)
	json.NewEncoder(w).Encode(result)
}

// parseCurlCommand parses a curl command into HTTP request components.
// Handles: -X/--request, -H/--header, -d/--data/--data-raw, -k/--insecure, -L, -b
func parseCurlCommand(cmd string) CurlParseResponse {
	result := CurlParseResponse{
		Method:  "GET",
		Headers: make(map[string]string),
	}

	// Normalize: remove leading "curl " and handle line continuations
	cmd = strings.TrimSpace(cmd)
	cmd = strings.TrimPrefix(cmd, "curl ")
	cmd = strings.TrimPrefix(cmd, "curl")
	cmd = strings.TrimSpace(cmd)
	// Remove backslash line continuations
	cmd = strings.ReplaceAll(cmd, "\\\n", " ")
	cmd = strings.ReplaceAll(cmd, "\\\r\n", " ")

	// Split into tokens, handling quoted strings
	var tokens []string
	current := ""
	inSingle := false
	inDouble := false
	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if inSingle {
			if ch == '\'' {
				inSingle = false
			} else {
				current += string(ch)
			}
			continue
		}
		if inDouble {
			if ch == '"' {
				inDouble = false
			} else if ch == '\\' && i+1 < len(cmd) {
				i++
				current += string(cmd[i])
			} else {
				current += string(ch)
			}
			continue
		}
		if ch == '\'' {
			inSingle = true
			continue
		}
		if ch == '"' {
			inDouble = true
			continue
		}
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
			if current != "" {
				tokens = append(tokens, current)
				current = ""
			}
			continue
		}
		current += string(ch)
	}
	if current != "" {
		tokens = append(tokens, current)
	}

	skipNext := false
	for i, token := range tokens {
		if skipNext {
			skipNext = false
			continue
		}

		switch token {
		case "-X", "--request":
			if i+1 < len(tokens) {
				result.Method = strings.ToUpper(tokens[i+1])
				skipNext = true
			}
		case "-H", "--header":
			if i+1 < len(tokens) {
				parts := strings.SplitN(tokens[i+1], ":", 2)
				if len(parts) == 2 {
					result.Headers[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
				}
				skipNext = true
			}
		case "-d", "--data", "--data-raw":
			if i+1 < len(tokens) {
				result.Body = tokens[i+1]
				if result.Method == "GET" {
					result.Method = "POST"
				}
				skipNext = true
			}
		case "-b", "--cookie":
			if i+1 < len(tokens) {
				result.Headers["Cookie"] = tokens[i+1]
				skipNext = true
			}
		default:
			// Skip flag-only items (tokens starting with -)
			if strings.HasPrefix(token, "-") {
				// If it's a combined flag like -sS or -vL, skip
				// (these are modifiers, not relevant for HTTP parsing)
				continue
			}
			// Any non-flag token could be the URL
			if strings.HasPrefix(token, "http://") || strings.HasPrefix(token, "https://") ||
				strings.Contains(token, "://") {
				result.URL = token
			} else if token != "" && result.URL == "" && !strings.HasPrefix(token, "-") {
				// Could be a bare hostname — try to detect URL pattern
				if strings.Contains(token, ".") || token == "localhost" {
					result.URL = token
				}
			}
		}
	}

	if result.URL == "" {
		result.Error = "could not extract URL from curl command"
	}

	// Add Content-Type header if body is present but no content-type set
	if result.Body != "" {
		if _, exists := result.Headers["Content-Type"]; !exists {
			// Guess JSON
			if strings.HasPrefix(strings.TrimSpace(result.Body), "{") || strings.HasPrefix(strings.TrimSpace(result.Body), "[") {
				result.Headers["Content-Type"] = "application/json"
			} else if strings.Contains(result.Body, "=") && !strings.Contains(result.Body, " ") {
				result.Headers["Content-Type"] = "application/x-www-form-urlencoded"
			}
		}
	}

	return result
}

// isBlockedTarget delegates to scopeguard.IsLocalOrListener, the
// authoritative classifier for Local_Or_Listener_Host shared by the
// web fetcher and the agent-side gate. Verdict for every target is
// identical to the pre-relocation in-package implementation; the
// shared package preserves the single-DNS-lookup-per-call contract
// (Requirement 3.8 / design.md → "DNS Lookup Semantics").
func (s *Server) isBlockedTarget(target string) bool {
	return scopeguard.IsLocalOrListener(scopeguard.Config{
		BindAddr: s.cfg.BindAddr,
		Port:     s.port,
	}, target)
}

// isPrivateOrMetadataURL checks whether a URL points to a private/RFC1918
// network, link-local address, or cloud metadata endpoint. This is used by
// the HTTP proxy endpoint to enforce stricter SSRF protection than the scan
// pipeline — the proxy is a general-purpose relay without the Agent's scope
// guard, so it must block requests that could reach internal infrastructure.
func isPrivateOrMetadataURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return false
	}
	host := u.Hostname()

	// Resolve the hostname to IP(s)
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		addrs, err := net.LookupHost(host)
		if err != nil || len(addrs) == 0 {
			return false // can't resolve — let it through, will fail naturally
		}
		for _, a := range addrs {
			if p := net.ParseIP(a); p != nil {
				ips = append(ips, p)
			}
		}
	}

	for _, ip := range ips {
		// RFC1918 private ranges: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
		if ip.IsPrivate() {
			return true
		}
		// Link-local: 169.254.0.0/16, fe80::/10 (includes cloud metadata 169.254.169.254)
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return true
		}
		// IPv6 unique local addresses (fc00::/7)
		if IsIPv6ULA(ip) {
			return true
		}
	}
	return false
}

// IsIPv6ULA reports whether an IP is an IPv6 Unique Local Address (fc00::/7).
func IsIPv6ULA(ip net.IP) bool {
	if ip.To4() != nil {
		return false
	}
	// fc00::/7: first 7 bits are 1111 110 = 0xfc or 0xfd
	return len(ip) == net.IPv6len && (ip[0]&0xfe == 0xfc)
}

// severityMeetsThreshold returns true if the vuln severity is at or above the minimum
// threshold. Empty threshold means "send everything".
// Severity hierarchy: info < low < medium < high < critical
func severityMeetsThreshold(severity, minSeverity string) bool {
	if minSeverity == "" {
		return true // no threshold = send all
	}
	order := map[string]int{
		"info":     0,
		"low":      1,
		"medium":   2,
		"high":     3,
		"critical": 4,
	}
	vulnLevel, ok1 := order[strings.ToLower(severity)]
	minLevel, ok2 := order[strings.ToLower(minSeverity)]
	if !ok1 || !ok2 {
		return true // unknown severity = send it
	}
	return vulnLevel >= minLevel
}

// startCaidoProxy launches Caido proxy in background if it's installed and not already running.
func startCaidoProxy() {
	cfg := config.Get()
	port := cfg.CaidoPort
	if port == 0 {
		port = 8080
	}

	// Check if something is already listening on the Caido port
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 1*time.Second)
	if err == nil {
		conn.Close()
		log.Printf("Caido proxy already running on port %d", port)
		return
	}

	// Check if caido binary exists
	caidoPath, err := exec.LookPath("caido")
	if err != nil {
		log.Printf("Caido not installed — proxy features will use direct HTTP (install from https://caido.io)")
		return
	}

	// Start Caido in background with --no-open (headless)
	cmd := exec.Command(caidoPath, "--no-open", "--listen", fmt.Sprintf("127.0.0.1:%d", port))
	cmd.Stdout = nil
	cmd.Stderr = nil

	if err := cmd.Start(); err != nil {
		log.Printf("⚠️  Failed to start Caido proxy: %v", err)
		return
	}

	// Don't wait for the process — let it run in background
	go func() {
		cmd.Wait() // Reap zombie process
	}()

	log.Printf("✅ Caido proxy started on port %d (PID: %d)", port, cmd.Process.Pid)
}


// Package terminal provides the terminal_execute tool.
package terminal

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"strings"
)

// ParseStructuredOutput detects known scanner output formats and returns
// a compact, token-efficient summary. If the output doesn't match any
// known pattern, it is returned unchanged.
//
// This function is the integration point for reducing context window
// consumption: a raw nmap XML scan can be 5000+ lines, but the compact
// summary is typically 20-50 lines — a 60-80% context reduction.
func ParseStructuredOutput(command, stdout string) string {
	if len(stdout) == 0 {
		return stdout
	}

	lowerCmd := strings.ToLower(command)

	switch {
	case isNmapXML(lowerCmd, stdout):
		return parseNmapXML(stdout)
	case isNucleiJSON(lowerCmd, stdout):
		return parseNucleiJSON(stdout)
	case isHttpxJSON(lowerCmd, stdout):
		return parseHttpxJSON(stdout)
	case isDNSxJSON(lowerCmd, stdout):
		return parseDNSxJSON(stdout)
	case isSubfinderJSON(lowerCmd, stdout):
		return parseSubfinderJSON(stdout)
	default:
		return stdout
	}
}

// ── nmap ──────────────────────────────────────────────────────────────────────

func isNmapXML(cmd, out string) bool {
	return strings.Contains(cmd, "nmap") &&
		(strings.Contains(out, "<?xml") || strings.Contains(out, "<nmaprun"))
}

// nmapHost represents a single host in nmap XML.
type nmapHost struct {
	Name       string `xml:"hostname/name,attr"`
	Addr       string `xml:"address,attr"`
	Status     string `xml:"status.state,attr"`
	Ports      []struct {
		Protocol  string `xml:"protocol,attr"`
		PortID    string `xml:"portid,attr"`
		State     string `xml:"state.state,attr"`
		Reason    string `xml:"state.reason,attr"`
		Service   string `xml:"service.name,attr"`
		Product   string `xml:"service.product,attr"`
		Version   string `xml:"service.version,attr"`
		ExtraInfo string `xml:"service.extrainfo,attr"`
	} `xml:"ports>port"`
}

type nmapRun struct {
	Hosts []nmapHost `xml:"host"`
}

func parseNmapXML(stdout string) string {
	var run nmapRun
	if err := xml.Unmarshal([]byte(stdout), &run); err != nil {
		// XML parse failed — return raw but truncated
		return stdout
	}

	var b strings.Builder
	b.WriteString("[nmap structured summary]\n")

	totalOpen := 0
	totalHosts := 0
	for _, host := range run.Hosts {
		if host.Status != "up" {
			continue
		}
		totalHosts++

		hostLabel := host.Addr
		if host.Name != "" {
			hostLabel = fmt.Sprintf("%s (%s)", host.Name, host.Addr)
		}

		openPorts := 0
		for _, p := range host.Ports {
			if p.State == "open" {
				openPorts++
				totalOpen++
			}
		}

		if openPorts == 0 {
			b.WriteString(fmt.Sprintf("  %s — up, no open ports\n", hostLabel))
			continue
		}

		b.WriteString(fmt.Sprintf("  %s — %d open ports:\n", hostLabel, openPorts))
		for _, p := range host.Ports {
			if p.State != "open" {
				continue
			}
			svc := p.Service
			if svc == "" {
				svc = "unknown"
			}
			if p.Product != "" {
				svc = fmt.Sprintf("%s %s", p.Product, p.Version)
				if p.ExtraInfo != "" {
					svc += fmt.Sprintf(" (%s)", p.ExtraInfo)
				}
			}
			b.WriteString(fmt.Sprintf("    %s/%s  %s  %s\n", p.PortID, p.Protocol, p.State, svc))
		}
	}

	b.WriteString(fmt.Sprintf("\n[total: %d hosts up, %d open ports]\n", totalHosts, totalOpen))
	return b.String()
}

// ── nuclei ────────────────────────────────────────────────────────────────────

func isNucleiJSON(cmd, out string) bool {
	return strings.Contains(cmd, "nuclei") &&
		strings.Contains(out, "{\"template")
}

// nucleiFinding represents a single nuclei JSON line.
type nucleiFinding struct {
	TemplateID   string `json:"template-id"`
	TemplateName string `json:"info.name"`
	Severity     string `json:"info.severity"`
	URL          string `json:"matched-at"`
	MatcherName  string `json:"matcher-name"`
	Type         string `json:"type"`
	// Fallback fields for different nuclei versions
	TemplateIDAlt  string `json:"templateID"`
	SeverityAlt    string `json:"severity"`
	MatchedAtAlt   string `json:"matched_at_alt"`
	InfoNameAlt    string `json:"name"`
}

func parseNucleiJSON(stdout string) string {
	lines := strings.Split(stdout, "\n")
	var findings []nucleiFinding
	failed := 0

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var f nucleiFinding
		if err := json.Unmarshal([]byte(line), &f); err != nil {
			failed++
			continue
		}
		findings = append(findings, f)
	}

	if len(findings) == 0 {
		return stdout
	}

	// Group by severity
	severityOrder := []string{"critical", "high", "medium", "low", "info"}
	grouped := make(map[string][]nucleiFinding)
	for _, f := range findings {
		sev := f.Severity
		if sev == "" {
			sev = f.SeverityAlt
		}
		if sev == "" {
			sev = "info"
		}
		sev = strings.ToLower(sev)
		grouped[sev] = append(grouped[sev], f)
	}

	var b strings.Builder
	b.WriteString("[nuclei structured summary]\n")

	for _, sev := range severityOrder {
		items := grouped[sev]
		if len(items) == 0 {
			continue
		}
		b.WriteString(fmt.Sprintf("\n  [%s] %d finding(s):\n", strings.ToUpper(sev), len(items)))
		for _, f := range items {
			name := f.TemplateName
			if name == "" {
				name = f.InfoNameAlt
			}
			if name == "" {
				name = f.TemplateID
			}
			if name == "" {
				name = f.TemplateIDAlt
			}
			url := f.URL
			if url == "" {
				url = f.MatchedAtAlt
			}
			b.WriteString(fmt.Sprintf("    - %s → %s\n", name, url))
		}
	}

	b.WriteString(fmt.Sprintf("\n[total: %d findings]\n", len(findings)))
	if failed > 0 {
		b.WriteString(fmt.Sprintf("[note: %d lines could not be parsed]\n", failed))
	}
	return b.String()
}

// ── httpx ─────────────────────────────────────────────────────────────────────

func isHttpxJSON(cmd, out string) bool {
	if !strings.Contains(cmd, "httpx") {
		return false
	}
	// httpx JSON lines start with {"url":
	return strings.Contains(out, "\"url\"") && strings.Contains(out, "{")
}

type httpxResult struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	Title      string `json:"title"`
	Tech       []string `json:"tech"`
	WebServer  string `json:"webserver"`
	Host       string `json:"host"`
	Input      string `json:"input"`
	Scheme     string `json:"scheme"`
	// Alt fields
	StatusCodeAlt int `json:"status-code"`
}

func parseHttpxJSON(stdout string) string {
	lines := strings.Split(stdout, "\n")
	var results []httpxResult
	failed := 0

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var r httpxResult
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			failed++
			continue
		}
		if r.URL == "" && r.Input != "" {
			r.URL = r.Input
		}
		results = append(results, r)
	}

	if len(results) == 0 {
		return stdout
	}

	var b strings.Builder
	b.WriteString("[httpx structured summary]\n\n")
	b.WriteString(fmt.Sprintf("  %-6s  %-40s  %-25s  %s\n", "STATUS", "URL", "TITLE", "TECH"))
	b.WriteString("  " + strings.Repeat("-", 100) + "\n")

	for _, r := range results {
		code := r.StatusCode
		if code == 0 {
			code = r.StatusCodeAlt
		}
		title := r.Title
		if len(title) > 25 {
			title = title[:22] + "..."
		}
		tech := strings.Join(r.Tech, ",")
		if tech == "" {
			tech = r.WebServer
		}
		if len(tech) > 30 {
			tech = tech[:27] + "..."
		}
		url := r.URL
		if len(url) > 40 {
			url = url[:37] + "..."
		}
		b.WriteString(fmt.Sprintf("  %-6d  %-40s  %-25s  %s\n", code, url, title, tech))
	}

	b.WriteString(fmt.Sprintf("\n[total: %d live hosts]\n", len(results)))
	if failed > 0 {
		b.WriteString(fmt.Sprintf("[note: %d lines could not be parsed]\n", failed))
	}
	return b.String()
}

// ── dnsx ──────────────────────────────────────────────────────────────────────

func isDNSxJSON(cmd, out string) bool {
	return strings.Contains(cmd, "dnsx") &&
		strings.Contains(out, "{\"host\"") && strings.Contains(out, "{")
}

type dnsxResult struct {
	Host    string   `json:"host"`
	A       []string `json:"a"`
	AAAA    []string `json:"aaaa"`
	CNAME   []string `json:"cname"`
	MX      []string `json:"mx"`
	NS      []string `json:"ns"`
	TXT     []string `json:"txt"`
	Status  string   `json:"status"`
}

func parseDNSxJSON(stdout string) string {
	lines := strings.Split(stdout, "\n")
	var results []dnsxResult
	failed := 0

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var r dnsxResult
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			failed++
			continue
		}
		results = append(results, r)
	}

	if len(results) == 0 {
		return stdout
	}

	var b strings.Builder
	b.WriteString("[dnsx structured summary]\n\n")

	for _, r := range results {
		if len(r.A) > 0 {
			b.WriteString(fmt.Sprintf("  %s → A: %s", r.Host, strings.Join(r.A, ", ")))
		} else if len(r.CNAME) > 0 {
			b.WriteString(fmt.Sprintf("  %s → CNAME: %s", r.Host, strings.Join(r.CNAME, ", ")))
		} else if len(r.MX) > 0 {
			b.WriteString(fmt.Sprintf("  %s → MX: %s", r.Host, strings.Join(r.MX, ", ")))
		} else if len(r.NS) > 0 {
			b.WriteString(fmt.Sprintf("  %s → NS: %s", r.Host, strings.Join(r.NS, ", ")))
		} else if len(r.TXT) > 0 {
			b.WriteString(fmt.Sprintf("  %s → TXT: %s", r.Host, strings.Join(r.TXT, ", ")))
		} else if len(r.AAAA) > 0 {
			b.WriteString(fmt.Sprintf("  %s → AAAA: %s", r.Host, strings.Join(r.AAAA, ", ")))
		} else {
			b.WriteString(fmt.Sprintf("  %s → (no records)", r.Host))
		}
		b.WriteString("\n")
	}

	b.WriteString(fmt.Sprintf("\n[total: %d DNS records]\n", len(results)))
	if failed > 0 {
		b.WriteString(fmt.Sprintf("[note: %d lines could not be parsed]\n", failed))
	}
	return b.String()
}

// ── subfinder ────────────────────────────────────────────────────────────────

func isSubfinderJSON(cmd, out string) bool {
	return strings.Contains(cmd, "subfinder") &&
		strings.Contains(out, "{\"host\"") && strings.Contains(out, "{")
}

type subfinderResult struct {
	Host   string `json:"host"`
	Source string `json:"source"`
}

func parseSubfinderJSON(stdout string) string {
	lines := strings.Split(stdout, "\n")
	var results []subfinderResult
	failed := 0

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var r subfinderResult
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			failed++
			continue
		}
		results = append(results, r)
	}

	if len(results) == 0 {
		return stdout
	}

	var b strings.Builder
	b.WriteString("[subfinder structured summary]\n\n")

	seen := make(map[string]bool)
	unique := 0
	for _, r := range results {
		if !seen[r.Host] {
			seen[r.Host] = true
			b.WriteString(fmt.Sprintf("  %s\n", r.Host))
			unique++
		}
	}

	b.WriteString(fmt.Sprintf("\n[total: %d subdomains (%d raw, %d duplicates removed)]\n",
		unique, len(results), len(results)-unique))
	if failed > 0 {
		b.WriteString(fmt.Sprintf("[note: %d lines could not be parsed]\n", failed))
	}
	return b.String()
}

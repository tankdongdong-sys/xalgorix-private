package web

import (
	"context"
	"encoding/json"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"log"
	"math"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// reportScriptPath points to the Python PDF generation script.
// It is resolved relative to the Xalgorix installation directory.
// On Linux this is typically /home/kali/xalgorix/scripts/report/generate_report.py
var reportScriptPath = ""

// findReportScript locates the generate_report.py script by searching
// common installation paths.
func findReportScript() string {
	if reportScriptPath != "" {
		return reportScriptPath
	}

	candidates := []string{
		// Relative to CWD (development)
		filepath.Join("scripts", "report", "generate_report.py"),
		// Installed alongside the binary
		filepath.Join("..", "scripts", "report", "generate_report.py"),
		// Absolute installation path
		"/home/kali/xalgorix/scripts/report/generate_report.py",
		"/opt/xalgorix/scripts/report/generate_report.py",
	}

	// Also try relative to the executable
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(exeDir, "scripts", "report", "generate_report.py"),
			filepath.Join(exeDir, "..", "scripts", "report", "generate_report.py"),
		)
	}

	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			reportScriptPath = p
			return p
		}
	}

	return ""
}

func parseReportTime(value string) time.Time {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, value); err == nil {
			return t
		}
	}
	return time.Time{}
}

func formatReportDate(t time.Time) string {
	if t.IsZero() {
		return "Not recorded"
	}
	return t.Format("January 2, 2006")
}

func formatReportTimestamp(t time.Time) string {
	if t.IsZero() {
		return "Not recorded"
	}
	return t.Format("2006-01-02 15:04:05 MST")
}

func formatReportDuration(startTime, endTime time.Time) string {
	if startTime.IsZero() || endTime.IsZero() || endTime.Before(startTime) {
		return "In progress"
	}
	d := endTime.Sub(startTime).Round(time.Second)
	if d.Hours() >= 1 {
		return fmt.Sprintf("%dh %dm %ds", int(d.Hours()), int(d.Minutes())%60, int(d.Seconds())%60)
	}
	if d.Minutes() >= 1 {
		return fmt.Sprintf("%dm %ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%ds", int(d.Seconds()))
}

func reportDisplayText(value string, fallback string, max int) string {
	value = strings.Join(strings.Fields(strings.TrimSpace(value)), " ")
	if value == "" {
		value = fallback
	}
	if max > 0 && len([]rune(value)) > max {
		runes := []rune(value)
		return string(runes[:max-3]) + "..."
	}
	return value
}

func reportHostLabel(target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return "Target"
	}
	parsed, err := url.Parse(target)
	if err == nil && parsed.Hostname() != "" {
		return parsed.Hostname()
	}
	if !strings.Contains(target, "://") {
		if parsed, err := url.Parse("https://" + target); err == nil && parsed.Hostname() != "" {
			return parsed.Hostname()
		}
	}
	return strings.Trim(target, "/")
}

func reportBrandName(scan *ScanRecord) string {
	if scan == nil {
		return "Target"
	}
	for _, candidate := range []string{scan.CompanyName, scan.Name, reportHostLabel(scan.Target), scan.Target} {
		candidate = strings.TrimSpace(candidate)
		if candidate != "" {
			return candidate
		}
	}
	return "Target"
}

func reportInitials(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "XT"
	}
	parts := strings.FieldsFunc(value, func(r rune) bool {
		return r == ' ' || r == '-' || r == '_' || r == '.' || r == '/' || r == ':'
	})
	initials := ""
	for _, part := range parts {
		for _, r := range part {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
				if r >= 'a' && r <= 'z' {
					r -= 'a' - 'A'
				}
				initials += string(r)
				break
			}
		}
		if len(initials) >= 2 {
			break
		}
	}
	if initials == "" {
		return "XT"
	}
	return initials
}

func validReportLogo(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".png" && ext != ".jpg" && ext != ".jpeg" {
		return false
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	_, _, err = image.DecodeConfig(file)
	return err == nil
}

func (s *Server) resolveReportLogoPath(logoPath string) (string, bool) {
	logoPath = strings.TrimSpace(logoPath)
	if logoPath == "" {
		return "", false
	}
	var candidates []string
	if strings.HasPrefix(logoPath, "/uploads/logos/") {
		candidates = append(candidates, filepath.Join(s.dataDir, "logos", filepath.Base(logoPath)))
	} else if filepath.IsAbs(logoPath) {
		candidates = append(candidates, logoPath)
	} else {
		candidates = append(candidates,
			filepath.Join(s.currentScanDir, logoPath),
			filepath.Join(s.dataDir, "logos", filepath.Base(logoPath)),
			logoPath,
		)
	}
	for _, candidate := range candidates {
		if validReportLogo(candidate) {
			return candidate, true
		}
	}
	return "", false
}

// riskScore computes a weighted overall risk score (0-10) from vulnerabilities.
// Formula: weighted average of top-5 CVSS scores + severity count penalty.
func riskScore(vulns []VulnSummary) float64 {
	if len(vulns) == 0 {
		return 0
	}
	// Collect CVSS values, fallback to severity-based defaults
	scores := make([]float64, 0, len(vulns))
	for _, v := range vulns {
		cvss := v.CVSS
		if cvss <= 0 {
			switch strings.ToLower(v.Severity) {
			case "critical":
				cvss = 9.5
			case "high":
				cvss = 7.5
			case "medium":
				cvss = 5.0
			case "low":
				cvss = 2.5
			default:
				cvss = 1.0
			}
		}
		scores = append(scores, cvss)
	}
	sort.Float64s(scores)
	// Take top-5 (or fewer) weighted average
	n := len(scores)
	top := 5
	if n < top {
		top = n
	}
	sum := 0.0
	for i := 0; i < top; i++ {
		sum += scores[n-1-i]
	}
	avg := sum / float64(top)
	// Severity count penalty: more criticals/highs push score up
	crit, high := 0, 0
	for _, v := range vulns {
		switch strings.ToLower(v.Severity) {
		case "critical":
			crit++
		case "high":
			high++
		}
	}
	penalty := math.Min(float64(crit)*0.15+float64(high)*0.05, 1.5)
	return math.Min(avg+penalty, 10.0)
}

// riskLabel returns a human-readable risk rating from a score.
func riskLabel(score float64) string {
	switch {
	case score >= 9.0:
		return "CRITICAL"
	case score >= 7.0:
		return "HIGH"
	case score >= 4.0:
		return "MEDIUM"
	case score >= 1.0:
		return "LOW"
	default:
		return "INFORMATIONAL"
	}
}

type reconReportSummary struct {
	DNSRecords   []string
	IPAddresses  []string
	Ports        []string
	Technologies []string
	URLs         []string
}

func (s reconReportSummary) hasData() bool {
	return len(s.DNSRecords)+len(s.IPAddresses)+len(s.Ports)+len(s.Technologies)+len(s.URLs) > 0
}

var (
	ipv4Re      = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	dnsRecordRe = regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+\.?)\s+(?:\d+\s+)?(?:in\s+)?(a|aaaa|cname|mx|ns|txt|soa)\s+(\S[^\r\n]{0,159})`)
	openPortRe  = regexp.MustCompile(`(?im)\b([0-9]{1,5})/(tcp|udp)\s+open\s+([^\s]+)?([^\r\n]{0,100})`)
)

// agentProseTypes are event types that contain natural language from the agent
// rather than structured tool output. These are skipped during recon extraction
// to avoid false positives (e.g., "the site uses WordPress" matching as a tech
// detection, or "check the A record" matching as a DNS record).
var agentProseTypes = map[string]bool{
	"agent":    true,
	"thought":  true,
	"decision": true,
	"message":  true,
	"llm":      true,
	"phase":    true,
}

func collectReconReportSummary(events []WSEvent) reconReportSummary {
	var summary reconReportSummary
	seenDNS := map[string]bool{}
	seenIP := map[string]bool{}
	seenPort := map[string]bool{}
	seenTech := map[string]bool{}
	seenURL := map[string]bool{}

	techSignals := map[string][]string{
		"Cloudflare": {"cloudflare", "cf-ray"},
		"Nginx":      {"nginx"},
		"Apache":     {"apache"},
		"IIS":        {"microsoft-iis", "iis/"},
		"WordPress":  {"wordpress", "wp-content"},
		"Laravel":    {"laravel"},
		"PHP":        {"x-powered-by: php", "phpsessid", ".php"},
		"Node.js":    {"node.js", "express", "x-powered-by: express"},
		"Next.js":    {"next.js", "_next/"},
		"React":      {"react", "react-dom"},
		"jQuery":     {"jquery"},
		"Django":     {"django", "csrftoken"},
		"Flask":      {"flask"},
		"Spring":     {"spring", "jsessionid"},
		"Tomcat":     {"tomcat"},
		"GraphQL":    {"graphql"},
	}

	for _, evt := range events {
		// Skip agent prose — only parse structured tool output to avoid
		// false positives from natural language descriptions.
		if agentProseTypes[evt.Type] {
			continue
		}

		text := evt.Output + "\n" + evt.Error
		for _, value := range evt.ToolArgs {
			text += "\n" + value
		}
		// Include Content only for non-prose events (e.g., tool_call Content
		// may contain a command summary). Agent messages are already filtered.
		if evt.Content != "" {
			text += "\n" + evt.Content
		}
		lower := strings.ToLower(text)

		for _, ip := range ipv4Re.FindAllString(text, -1) {
			if validIPv4(ip) {
				addUnique(&summary.IPAddresses, seenIP, ip, 40)
			}
		}

		for _, match := range dnsRecordRe.FindAllStringSubmatch(text, -1) {
			if len(match) == 4 {
				record := fmt.Sprintf("%s %s %s", strings.TrimSpace(match[1]), strings.ToUpper(match[2]), strings.TrimSpace(match[3]))
				addUnique(&summary.DNSRecords, seenDNS, record, 40)
			}
		}

		for _, match := range openPortRe.FindAllStringSubmatch(text, -1) {
			if len(match) >= 4 {
				port := strings.TrimSpace(match[1])
				service := strings.TrimSpace(match[3] + match[4])
				if service == "" {
					service = "unknown"
				}
				addUnique(&summary.Ports, seenPort, fmt.Sprintf("%s/%s %s", port, strings.ToLower(match[2]), service), 40)
			}
		}

		for tech, signals := range techSignals {
			for _, signal := range signals {
				if strings.Contains(lower, signal) {
					addUnique(&summary.Technologies, seenTech, tech, 30)
					break
				}
			}
		}

		for _, word := range strings.Fields(text) {
			if strings.Contains(word, "http://") || strings.Contains(word, "https://") {
				if u := extractURL(word); u != "" {
					addUnique(&summary.URLs, seenURL, u, 50)
				}
			}
		}
	}

	sort.Strings(summary.DNSRecords)
	sort.Strings(summary.IPAddresses)
	sort.Strings(summary.Ports)
	sort.Strings(summary.Technologies)
	sort.Strings(summary.URLs)
	return summary
}

func addUnique(values *[]string, seen map[string]bool, value string, max int) {
	value = strings.TrimSpace(value)
	if value == "" || seen[value] || len(*values) >= max {
		return
	}
	seen[value] = true
	*values = append(*values, value)
}

func validIPv4(ip string) bool {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		var n int
		if _, err := fmt.Sscanf(part, "%d", &n); err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

// methodologyPhaseNames maps phase number to name for report display.
var methodologyPhaseNames = map[int]string{
	1:  "Deep Reconnaissance & Attack Surface Mapping",
	2:  "Manual Vulnerability Discovery",
	3:  "Directory & File Discovery",
	4:  "CORS & Cookie Analysis",
	5:  "Authentication & Session Testing",
	6:  "Injection Testing",
	7:  "SSRF Testing",
	8:  "IDOR & Broken Access Control",
	9:  "API & GraphQL Testing",
	10: "File Upload Testing",
	11: "Deserialization & RCE",
	12: "Race Conditions & Business Logic",
	13: "Subdomain Takeover",
	14: "Open Redirect Testing",
	15: "Email Security Testing",
	16: "Cloud & Infrastructure",
	17: "WebSocket Testing",
	18: "CMS-Specific Testing",
	19: "Broken Link Hijacking & Content Spoofing",
	20: "Exploit Verification",
	21: "Zero-Day & Novel Vulnerability Discovery",
	22: "Final Report",
}

// generateReport creates a professional PDF pentest report for a scan.
// It serializes the scan data to JSON and delegates PDF generation to a
// Python script (scripts/report/generate_report.py) that uses ReportLab,
// which has robust CJK font support.
func (s *Server) generateReport(scan *ScanRecord) (string, error) {
	reportID := scan.ID
	if strings.TrimSpace(reportID) == "" && s.currentScanDir != "" {
		reportID = filepath.Base(s.currentScanDir)
	}
	if strings.TrimSpace(reportID) == "" {
		reportID = "scan"
	}
	filename := fmt.Sprintf("xalgorix_report_%s.pdf", reportID)
	outPath := filepath.Join(s.currentScanDir, filename)
	if s.currentScanDir == "" {
		outPath = filepath.Join(s.dataDir, filename)
	}

	// Locate the Python report script
	script := findReportScript()
	if script == "" {
		return "", fmt.Errorf("report generation script not found (scripts/report/generate_report.py)")
	}

	// Serialize scan data to a temp JSON file for the Python script
	jsonData := map[string]interface{}{
		"scan": scan,
	}
	jsonBytes, err := json.Marshal(jsonData)
	if err != nil {
		return "", fmt.Errorf("failed to marshal scan data: %w", err)
	}

	tmpFile, err := os.CreateTemp("", "xalgorix-report-*.json")
	if err != nil {
		return "", fmt.Errorf("failed to create temp file: %w", err)
	}
	jsonPath := tmpFile.Name()
	if _, err := tmpFile.Write(jsonBytes); err != nil {
		tmpFile.Close()
		os.Remove(jsonPath)
		return "", fmt.Errorf("failed to write temp JSON: %w", err)
	}
	tmpFile.Close()
	defer os.Remove(jsonPath)

	// Run the Python report generator with a 60-second timeout.
	// Without this, a hung or misbehaving script would block the
	// handler goroutine indefinitely, tying up server resources.
	ctx, cancel := context.WithTimeout(context.Background(), reportGenerationTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "python3", script, jsonPath, outPath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			log.Printf("[report] Python script timed out after 60s")
			return "", fmt.Errorf("report generation timed out after 60 seconds")
		}
		log.Printf("[report] Python script error: %s", string(output))
		return "", fmt.Errorf("report generation failed: %w\nOutput: %s", err, string(output))
	}

	log.Printf("[report] PDF generated successfully: %s", outPath)
	return outPath, nil
}

// extractURL extracts a clean URL from a string
func extractURL(s string) string {
	start := strings.Index(s, "http")
	if start == -1 {
		return ""
	}
	end := len(s)
	delimiters := []string{" ", "\"", "'", ">", "<", "|", "\n", "\r"}
	for _, d := range delimiters {
		if idx := strings.Index(s[start:], d); idx != -1 && start+idx < end {
			end = start + idx
		}
	}
	url := s[start:end]
	url = strings.TrimSpace(url)
	url = strings.TrimRight(url, ".,;:!)]}>")
	return url
}

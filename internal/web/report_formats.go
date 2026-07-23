// Package web — multi-format report export.
//
// F1-2: Extends the existing PDF-only report download endpoint to support
// Markdown, SARIF, CSV, and HTML output formats via a ?format= query
// parameter.  Each format is generated in pure Go (no external scripts)
// so that report generation works without Python/wkhtmltopdf installed.
//
// Supported formats:
//   - pdf     — existing Python-based PDF (default)
//   - markdown — human-readable Markdown document
//   - sarif   — Static Analysis Results Interchange Format v2.1.0
//   - csv     — flat CSV table of vulnerabilities
//   - html    — self-contained HTML report
package web

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// supportedReportFormats is the set of accepted ?format= values.
var supportedReportFormats = map[string]bool{
	"pdf":      true,
	"markdown": true,
	"sarif":    true,
	"csv":      true,
	"html":     true,
}

// reportFormatMIME maps format to its Content-Type.
var reportFormatMIME = map[string]string{
	"pdf":      "application/pdf",
	"markdown": "text/markdown; charset=utf-8",
	"sarif":    "application/json",
	"csv":      "text/csv; charset=utf-8",
	"html":     "text/html; charset=utf-8",
}

// reportFileExt maps format to the file extension used in
// Content-Disposition.
var reportFileExt = map[string]string{
	"pdf":      ".pdf",
	"markdown": ".md",
	"sarif":    ".sarif.json",
	"csv":      ".csv",
	"html":     ".html",
}

// ── Markdown ──────────────────────────────────────────────────────

func writeMarkdownReport(w io.Writer, scan *ScanRecord, recon reconReportSummary) {
	brand := reportBrandName(scan)
	startTime := parseReportTime(scan.StartedAt)
	endTime := parseReportTime(scan.FinishedAt)

	fmt.Fprintf(w, "# Penetration Test Report: %s\n\n", brand)
	fmt.Fprintf(w, "## Scan Information\n\n")
	fmt.Fprintf(w, "| Field | Value |\n")
	fmt.Fprintf(w, "|-------|-------|\n")
	fmt.Fprintf(w, "| Scan ID | %s |\n", scan.ID)
	if scan.Name != "" {
		fmt.Fprintf(w, "| Scan Name | %s |\n", scan.Name)
	}
	fmt.Fprintf(w, "| Target | %s |\n", scan.Target)
	fmt.Fprintf(w, "| Started | %s |\n", formatReportTimestamp(startTime))
	fmt.Fprintf(w, "| Finished | %s |\n", formatReportTimestamp(endTime))
	fmt.Fprintf(w, "| Duration | %s |\n", formatReportDuration(startTime, endTime))
	fmt.Fprintf(w, "| Status | %s |\n", scan.Status)
	fmt.Fprintf(w, "| Scan Mode | %s |\n", scan.ScanMode)
	if scan.Instruction != "" {
		fmt.Fprintf(w, "| Instruction | %s |\n", scan.Instruction)
	}
	fmt.Fprintf(w, "| Total Tokens | %d |\n", scan.TotalTokens)
	fmt.Fprintf(w, "\n")

	// Risk score
	rs := riskScore(scan.Vulns)
	fmt.Fprintf(w, "## Risk Assessment\n\n")
	fmt.Fprintf(w, "**Overall Risk Score:** %.1f/10 (%s)\n\n", rs, riskLabel(rs))

	// Severity summary
	fmt.Fprintf(w, "### Severity Summary\n\n")
	sevCounts := make(map[string]int)
	for _, v := range scan.Vulns {
		sevCounts[strings.ToLower(v.Severity)]++
	}
	fmt.Fprintf(w, "| Severity | Count |\n")
	fmt.Fprintf(w, "|----------|-------|\n")
	for _, sev := range []string{"critical", "high", "medium", "low", "informational"} {
		if sevCounts[sev] > 0 {
			fmt.Fprintf(w, "| %s | %d |\n", strings.Title(sev), sevCounts[sev])
		}
	}
	fmt.Fprintf(w, "\n")

	// Recon summary
	if recon.hasData() {
		fmt.Fprintf(w, "## Reconnaissance Summary\n\n")
		if len(recon.IPAddresses) > 0 {
			fmt.Fprintf(w, "### IP Addresses\n\n")
			for _, ip := range recon.IPAddresses {
				fmt.Fprintf(w, "- %s\n", ip)
			}
			fmt.Fprintf(w, "\n")
		}
		if len(recon.Ports) > 0 {
			fmt.Fprintf(w, "### Open Ports\n\n")
			for _, port := range recon.Ports {
				fmt.Fprintf(w, "- %s\n", port)
			}
			fmt.Fprintf(w, "\n")
		}
		if len(recon.Technologies) > 0 {
			fmt.Fprintf(w, "### Technologies Detected\n\n")
			for _, tech := range recon.Technologies {
				fmt.Fprintf(w, "- %s\n", tech)
			}
			fmt.Fprintf(w, "\n")
		}
	}

	// Vulnerabilities
	fmt.Fprintf(w, "## Vulnerabilities\n\n")
	if len(scan.Vulns) == 0 {
		fmt.Fprintf(w, "No vulnerabilities were identified during this assessment.\n\n")
	} else {
		// Sort by severity
		sortedVulns := make([]VulnSummary, len(scan.Vulns))
		copy(sortedVulns, scan.Vulns)
		sort.Slice(sortedVulns, func(i, j int) bool {
			return severityRank(sortedVulns[i].Severity) > severityRank(sortedVulns[j].Severity)
		})

		for i, vuln := range sortedVulns {
			fmt.Fprintf(w, "### %d. %s\n\n", i+1, vuln.Title)
			fmt.Fprintf(w, "| Field | Value |\n")
			fmt.Fprintf(w, "|-------|-------|\n")
			fmt.Fprintf(w, "| Severity | **%s** |\n", strings.Title(vuln.Severity))
			if vuln.CVSS > 0 {
				fmt.Fprintf(w, "| CVSS | %.1f |\n", vuln.CVSS)
			}
			if vuln.CVSSVector != "" {
				fmt.Fprintf(w, "| CVSS Vector | `%s` |\n", vuln.CVSSVector)
			}
			if vuln.Target != "" {
				fmt.Fprintf(w, "| Target | %s |\n", vuln.Target)
			}
			fmt.Fprintf(w, "| Endpoint | %s |\n", vuln.Endpoint)
			if vuln.CVE != "" {
				fmt.Fprintf(w, "| CVE | %s |\n", vuln.CVE)
			}
			if vuln.CWE != "" {
				fmt.Fprintf(w, "| CWE | %s |\n", vuln.CWE)
			}
			if vuln.OWASPCategory != "" {
				fmt.Fprintf(w, "| OWASP | %s |\n", vuln.OWASPCategory)
			}
			if vuln.Method != "" {
				fmt.Fprintf(w, "| Method | %s |\n", vuln.Method)
			}
			if vuln.Status != "" {
				fmt.Fprintf(w, "| Status | %s |\n", vuln.Status)
			}
			if vuln.FirstSeen != "" {
				fmt.Fprintf(w, "| First Seen | %s |\n", vuln.FirstSeen)
			}
			if vuln.DuplicateCount > 0 {
				fmt.Fprintf(w, "| Duplicate Count | %d |\n", vuln.DuplicateCount)
			}
			if len(vuln.Tags) > 0 {
				fmt.Fprintf(w, "| Tags | %s |\n", strings.Join(vuln.Tags, ", "))
			}
			fmt.Fprintf(w, "\n")

			if vuln.Description != "" {
				fmt.Fprintf(w, "**Description:** %s\n\n", vuln.Description)
			}
			if vuln.Impact != "" {
				fmt.Fprintf(w, "**Impact:** %s\n\n", vuln.Impact)
			}
			if vuln.Remediation != "" {
				fmt.Fprintf(w, "**Remediation:** %s\n\n", vuln.Remediation)
			}
			if vuln.PoCDescription != "" {
				fmt.Fprintf(w, "**Proof of Concept:** %s\n\n", vuln.PoCDescription)
			}
			if vuln.HttpPoC != "" {
				fmt.Fprintf(w, "**HTTP PoC:**\n```\n%s\n```\n\n", vuln.HttpPoC)
			}
		}
	}

	// Footer
	fmt.Fprintf(w, "---\n\n")
	fmt.Fprintf(w, "*Generated by Xalgorix on %s*\n", time.Now().Format("January 2, 2006 15:04:05 MST"))
}

// ── SARIF v2.1.0 ──────────────────────────────────────────────────
//
// Specification: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
// This is the standard interchange format for static analysis results,
// widely supported by GitHub Code Scanning, Azure DevOps, VS Code, etc.

func writeSARIFReport(w io.Writer, scan *ScanRecord) {
	brand := reportBrandName(scan)
	startTime := parseReportTime(scan.StartedAt)

	type sarifArtifact struct {
		Location struct {
			URI string `json:"uri"`
		} `json:"location"`
	}

	type sarifRegion struct {
		StartLine   int `json:"startLine,omitempty"`
		StartColumn int `json:"startColumn,omitempty"`
	}

	type sarifLocation struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI  string `json:"uri"`
				URIBaseID string `json:"uriBaseId,omitempty"`
			} `json:"artifactLocation"`
			Region *sarifRegion `json:"region,omitempty"`
		} `json:"physicalLocation"`
	}

	type sarifResult struct {
		RuleID    string          `json:"ruleId"`
		RuleIndex int             `json:"ruleIndex"`
		Level     string          `json:"level"`
		Message   struct {
			Text string `json:"text"`
		} `json:"message"`
		Locations []sarifLocation `json:"locations,omitempty"`
		CWE       uint            `json:"cwe,omitempty"`
		Tags      []string        `json:"tags,omitempty"`
		Fingerprints map[string]string `json:"fingerprints,omitempty"`
	}

	type sarifRule struct {
		ID               string `json:"id"`
		Name             string `json:"name"`
		ShortDescription struct {
			Text string `json:"text"`
		} `json:"shortDescription"`
		FullDescription struct {
			Text string `json:"text"`
		} `json:"fullDescription"`
		HelpURI   string `json:"helpUri,omitempty"`
		Properties map[string]any `json:"properties,omitempty"`
	}

	type sarifDriver struct {
		Name           string       `json:"name"`
		Version        string       `json:"version"`
		InformationURI string       `json:"informationUri"`
		Rules          []sarifRule  `json:"rules"`
	}

	type sarifTool struct {
		Driver sarifDriver `json:"driver"`
	}

	type sarifRun struct {
		Tool        sarifTool        `json:"tool"`
		Results     []sarifResult    `json:"results"`
		Invocations []map[string]any `json:"invocations,omitempty"`
	}

	// Build rules and results
	ruleMap := make(map[string]int) // rule key → index
	var rules []sarifRule
	var results []sarifResult

	for _, vuln := range scan.Vulns {
		// Create a rule ID from CWE or title
		ruleID := vuln.CWE
		if ruleID == "" {
			ruleID = sanitizeSARIFRuleID(vuln.Title)
		}

		// Ensure rule exists
		if _, exists := ruleMap[ruleID]; !exists {
			rule := sarifRule{
				ID:   ruleID,
				Name: reportDisplayText(vuln.Title, "Untitled", 80),
			}
			rule.ShortDescription.Text = reportDisplayText(vuln.Title, "Untitled", 120)
			rule.FullDescription.Text = reportDisplayText(vuln.Description, "", 500)
			if vuln.CWE != "" {
				rule.HelpURI = fmt.Sprintf("https://cwe.mitre.org/data/definitions/%s.html", strings.TrimPrefix(strings.ToUpper(vuln.CWE), "CWE-"))
			}
			rule.Properties = map[string]any{
				"security-severity": vuln.Severity,
			}
			if vuln.CVSS > 0 {
				rule.Properties["cvss"] = vuln.CVSS
			}
			ruleMap[ruleID] = len(rules)
			rules = append(rules, rule)
		}

		// Build result
		result := sarifResult{
			RuleID:    ruleID,
			RuleIndex: ruleMap[ruleID],
			Level:     sarifLevel(vuln.Severity),
		}
		result.Message.Text = vuln.Title
		if vuln.Description != "" {
			result.Message.Text += ": " + vuln.Description
		}

		// Location — use target/endpoint
		if vuln.Endpoint != "" || vuln.Target != "" {
			loc := sarifLocation{}
			loc.PhysicalLocation.ArtifactLocation.URI = vuln.Endpoint
			if loc.PhysicalLocation.ArtifactLocation.URI == "" {
				loc.PhysicalLocation.ArtifactLocation.URI = vuln.Target
			}
			result.Locations = append(result.Locations, loc)
		}

		// Tags
		tags := []string{vuln.Severity}
		if vuln.Status != "" {
			tags = append(tags, "status:"+vuln.Status)
		}
		tags = append(tags, vuln.Tags...)
		result.Tags = tags

		// Fingerprint for dedup
		result.Fingerprints = map[string]string{
			"primaryLocationLineHash": vulnSummaryKey(vuln),
		}

		results = append(results, result)
	}

	// Build run
	run := sarifRun{
		Tool: sarifTool{
			Driver: sarifDriver{
				Name:           "Xalgorix",
				Version:        Version,
				InformationURI: "https://github.com/xalgord/xalgorix",
				Rules:          rules,
			},
		},
		Results: results,
		Invocations: []map[string]any{
			{
				"executionSuccessful": true,
				"startTimeUtc":        startTime.Format(time.RFC3339),
				"arguments":           []string{scan.Target},
			},
		},
	}

	// SARIF document envelope
	envelope := map[string]any{
		"$schema":  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		"version":  "2.1.0",
		"runs":     []sarifRun{run},
	}

	_ = brand // used via run invocations
	json.NewEncoder(w).Encode(envelope)
}

func sarifLevel(severity string) string {
	switch strings.ToLower(severity) {
	case "critical":
		return "error"
	case "high":
		return "error"
	case "medium":
		return "warning"
	case "low":
		return "note"
	default:
		return "note"
	}
}

func sanitizeSARIFRuleID(title string) string {
	// SARIF rule IDs must be valid identifiers
	id := strings.ToLower(title)
	id = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, id)
	id = strings.Trim(id, "_-")
	if len(id) > 64 {
		id = id[:64]
	}
	if id == "" {
		id = "unknown"
	}
	return "xalgorix/" + id
}

// ── CSV ───────────────────────────────────────────────────────────

func writeCSVReport(w io.Writer, scan *ScanRecord) {
	writer := csv.NewWriter(w)
	defer writer.Flush()

	// Header
	header := []string{
		"ID", "Title", "Severity", "CVSS", "CVSS Vector",
		"Target", "Endpoint", "CVE", "CWE", "OWASP Category",
		"Method", "Status", "Description", "Impact",
		"Remediation", "PoC Description", "HTTP PoC",
		"Tags", "First Seen", "Last Seen", "Duplicate Count",
		"Scan ID", "Scan Name", "Scan Target",
	}
	writer.Write(header)

	// Rows
	for _, vuln := range scan.Vulns {
		row := []string{
			vuln.ID,
			vuln.Title,
			vuln.Severity,
			fmt.Sprintf("%.1f", vuln.CVSS),
			vuln.CVSSVector,
			vuln.Target,
			vuln.Endpoint,
			vuln.CVE,
			vuln.CWE,
			vuln.OWASPCategory,
			vuln.Method,
			vuln.Status,
			vuln.Description,
			vuln.Impact,
			vuln.Remediation,
			vuln.PoCDescription,
			vuln.HttpPoC,
			strings.Join(vuln.Tags, "; "),
			vuln.FirstSeen,
			vuln.LastSeen,
			fmt.Sprintf("%d", vuln.DuplicateCount),
			scan.ID,
			scan.Name,
			scan.Target,
		}
		writer.Write(row)
	}
}

// ── HTML ──────────────────────────────────────────────────────────

func writeHTMLReport(w io.Writer, scan *ScanRecord, recon reconReportSummary) {
	brand := reportBrandName(scan)
	startTime := parseReportTime(scan.StartedAt)
	endTime := parseReportTime(scan.FinishedAt)
	rs := riskScore(scan.Vulns)

	// Sort vulns by severity
	sortedVulns := make([]VulnSummary, len(scan.Vulns))
	copy(sortedVulns, scan.Vulns)
	sort.Slice(sortedVulns, func(i, j int) bool {
		return severityRank(sortedVulns[i].Severity) > severityRank(sortedVulns[j].Severity)
	})

	// Severity counts
	sevCounts := make(map[string]int)
	for _, v := range scan.Vulns {
		sevCounts[strings.ToLower(v.Severity)]++
	}

	fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Pentest Report: %s</title>
<style>
  :root { --critical: #dc3545; --high: #fd7e14; --medium: #ffc107; --low: #28a745; --info: #17a2b8; }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #333; line-height: 1.6; background: #f8f9fa; }
  .container { max-width: 1100px; margin: 0 auto; padding: 20px; }
  h1 { color: #1a1a2e; margin-bottom: 8px; font-size: 1.8em; }
  h2 { color: #16213e; margin: 24px 0 12px; border-bottom: 2px solid #e9ecef; padding-bottom: 6px; }
  h3 { color: #0f3460; margin: 16px 0 8px; }
  table { width: 100%%; border-collapse: collapse; margin: 12px 0; }
  th, td { padding: 8px 12px; text-align: left; border-bottom: 1px solid #dee2e6; }
  th { background: #e9ecef; font-weight: 600; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; color: #fff; font-weight: 600; font-size: 0.85em; }
  .badge-critical { background: var(--critical); }
  .badge-high { background: var(--high); }
  .badge-medium { background: var(--medium); color: #333; }
  .badge-low { background: var(--low); }
  .badge-info { background: var(--info); }
  .vuln-card { background: #fff; border-radius: 8px; padding: 16px; margin: 12px 0; box-shadow: 0 1px 3px rgba(0,0,0,0.1); border-left: 4px solid #ccc; }
  .vuln-card.critical { border-left-color: var(--critical); }
  .vuln-card.high { border-left-color: var(--high); }
  .vuln-card.medium { border-left-color: var(--medium); }
  .vuln-card.low { border-left-color: var(--low); }
  .vuln-card.informational { border-left-color: var(--info); }
  .risk-score { font-size: 2em; font-weight: 700; }
  .risk-critical { color: var(--critical); }
  .risk-high { color: var(--high); }
  .risk-medium { color: var(--medium); }
  .risk-low { color: var(--low); }
  .risk-info { color: var(--info); }
  .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 8px; }
  .meta-item { background: #fff; padding: 12px; border-radius: 6px; }
  .meta-label { font-size: 0.85em; color: #6c757d; text-transform: uppercase; }
  .meta-value { font-size: 1.1em; font-weight: 500; }
  pre { background: #f1f3f5; padding: 10px; border-radius: 4px; overflow-x: auto; font-size: 0.9em; }
  code { background: #f1f3f5; padding: 1px 4px; border-radius: 2px; }
  .footer { margin-top: 32px; padding-top: 16px; border-top: 1px solid #dee2e6; color: #6c757d; font-size: 0.85em; }
  .tag { display: inline-block; background: #e9ecef; padding: 1px 6px; border-radius: 3px; font-size: 0.8em; margin-right: 4px; }
</style>
</head>
<body>
<div class="container">
<h1>Pentest Report: %s</h1>
<p style="color:#6c757d">Generated by Xalgorix on %s</p>

<h2>Scan Information</h2>
<div class="meta-grid">
  <div class="meta-item"><div class="meta-label">Target</div><div class="meta-value">%s</div></div>
  <div class="meta-item"><div class="meta-label">Started</div><div class="meta-value">%s</div></div>
  <div class="meta-item"><div class="meta-label">Finished</div><div class="meta-value">%s</div></div>
  <div class="meta-item"><div class="meta-label">Duration</div><div class="meta-value">%s</div></div>
  <div class="meta-item"><div class="meta-label">Status</div><div class="meta-value">%s</div></div>
  <div class="meta-item"><div class="meta-label">Scan Mode</div><div class="meta-value">%s</div></div>
</div>

<h2>Risk Assessment</h2>
<div class="meta-grid">
  <div class="meta-item"><div class="meta-label">Risk Score</div><div class="meta-value risk-%s">%.1f / 10</div></div>
  <div class="meta-item"><div class="meta-label">Risk Level</div><div class="meta-value">%s</div></div>
  <div class="meta-item"><div class="meta-label">Total Vulnerabilities</div><div class="meta-value">%d</div></div>
</div>

<h2>Severity Summary</h2>
<table>
<tr><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Informational</th></tr>
<tr>
  <td style="color:var(--critical);font-weight:700">%d</td>
  <td style="color:var(--high);font-weight:700">%d</td>
  <td style="color:var(--medium);font-weight:700">%d</td>
  <td style="color:var(--low);font-weight:700">%d</td>
  <td style="color:var(--info);font-weight:700">%d</td>
</tr>
</table>
`,
		brand,
		brand,
		time.Now().Format("January 2, 2006 15:04:05 MST"),
		scan.Target,
		formatReportTimestamp(startTime),
		formatReportTimestamp(endTime),
		formatReportDuration(startTime, endTime),
		scan.Status,
		scan.ScanMode,
		strings.ToLower(riskLabel(rs)),
		rs,
		riskLabel(rs),
		len(scan.Vulns),
		sevCounts["critical"],
		sevCounts["high"],
		sevCounts["medium"],
		sevCounts["low"],
		sevCounts["informational"],
	)

	// Recon section
	if recon.hasData() {
		fmt.Fprintf(w, "<h2>Reconnaissance Summary</h2>\n")
		if len(recon.IPAddresses) > 0 {
			fmt.Fprintf(w, "<h3>IP Addresses</h3><ul>")
			for _, ip := range recon.IPAddresses {
				fmt.Fprintf(w, "<li>%s</li>", ip)
			}
			fmt.Fprintf(w, "</ul>")
		}
		if len(recon.Ports) > 0 {
			fmt.Fprintf(w, "<h3>Open Ports</h3><ul>")
			for _, port := range recon.Ports {
				fmt.Fprintf(w, "<li>%s</li>", port)
			}
			fmt.Fprintf(w, "</ul>")
		}
		if len(recon.Technologies) > 0 {
			fmt.Fprintf(w, "<h3>Technologies</h3><ul>")
			for _, tech := range recon.Technologies {
				fmt.Fprintf(w, "<li>%s</li>", tech)
			}
			fmt.Fprintf(w, "</ul>")
		}
	}

	// Vulnerabilities
	fmt.Fprintf(w, "<h2>Vulnerabilities</h2>\n")
	if len(sortedVulns) == 0 {
		fmt.Fprintf(w, "<p>No vulnerabilities were identified during this assessment.</p>\n")
	} else {
		for i, vuln := range sortedVulns {
			sevClass := strings.ToLower(vuln.Severity)
			fmt.Fprintf(w, `<div class="vuln-card %s">
<h3>%d. %s <span class="badge badge-%s">%s</span></h3>
<table>
<tr><td><strong>Endpoint</strong></td><td>%s</td></tr>
`,
				sevClass,
				i+1,
				vuln.Title,
				sevClass,
				strings.Title(vuln.Severity),
				vuln.Endpoint,
			)
			if vuln.CVSS > 0 {
				fmt.Fprintf(w, "<tr><td><strong>CVSS</strong></td><td>%.1f <code>%s</code></td></tr>\n", vuln.CVSS, vuln.CVSSVector)
			}
			if vuln.Target != "" {
				fmt.Fprintf(w, "<tr><td><strong>Target</strong></td><td>%s</td></tr>\n", vuln.Target)
			}
			if vuln.CVE != "" {
				fmt.Fprintf(w, "<tr><td><strong>CVE</strong></td><td>%s</td></tr>\n", vuln.CVE)
			}
			if vuln.CWE != "" {
				fmt.Fprintf(w, "<tr><td><strong>CWE</strong></td><td>%s</td></tr>\n", vuln.CWE)
			}
			if vuln.OWASPCategory != "" {
				fmt.Fprintf(w, "<tr><td><strong>OWASP</strong></td><td>%s</td></tr>\n", vuln.OWASPCategory)
			}
			if vuln.Status != "" {
				fmt.Fprintf(w, "<tr><td><strong>Status</strong></td><td>%s</td></tr>\n", vuln.Status)
			}
			fmt.Fprintf(w, "</table>\n")

			if vuln.Description != "" {
				fmt.Fprintf(w, "<p><strong>Description:</strong> %s</p>\n", vuln.Description)
			}
			if vuln.Impact != "" {
				fmt.Fprintf(w, "<p><strong>Impact:</strong> %s</p>\n", vuln.Impact)
			}
			if vuln.Remediation != "" {
				fmt.Fprintf(w, "<p><strong>Remediation:</strong> %s</p>\n", vuln.Remediation)
			}
			if vuln.HttpPoC != "" {
				fmt.Fprintf(w, "<p><strong>HTTP PoC:</strong></p><pre>%s</pre>\n", vuln.HttpPoC)
			}
			if len(vuln.Tags) > 0 {
				fmt.Fprintf(w, "<p>")
				for _, tag := range vuln.Tags {
					fmt.Fprintf(w, "<span class=\"tag\">%s</span>", tag)
				}
				fmt.Fprintf(w, "</p>\n")
			}

			fmt.Fprintf(w, "</div>\n")
		}
	}

	fmt.Fprintf(w, `
<div class="footer">
<p>Generated by <strong>Xalgorix</strong> on %s</p>
<p>Scan ID: %s | Target: %s</p>
</div>
</div>
</body>
</html>
`,
		time.Now().Format("January 2, 2006 15:04:05 MST"),
		scan.ID,
		scan.Target,
	)
}

// ── Unified report handler ────────────────────────────────────────

// handleDownloadReportFormat handles GET /api/report/{scanID}?format=xxx.
// It extends the original PDF-only handler with multi-format support.
// When format=pdf (or no format specified), it delegates to the existing
// Python-based PDF generation. For other formats, it generates the report
// in pure Go.
func (s *Server) handleDownloadReportFormat(w http.ResponseWriter, r *http.Request) {
	scanID := r.PathValue("scanID")
	if scanID == "" {
		scanID = strings.TrimPrefix(r.URL.Path, "/api/report/")
	}
	scanID = filepath.Base(scanID)
	if scanID == "" || scanID == "." || scanID == "/" {
		http.Error(w, "scan ID required", http.StatusBadRequest)
		return
	}

	// Determine format
	format := strings.ToLower(r.URL.Query().Get("format"))
	if format == "" {
		format = "pdf"
	}
	if !supportedReportFormats[format] {
		http.Error(w, fmt.Sprintf("unsupported format %q (supported: pdf, markdown, sarif, csv, html)", format), http.StatusBadRequest)
		return
	}

	// Resolve scan record
	scanDir, rec := s.findScanByID(scanID)
	if scanDir == "" || rec == nil {
		s.instancesMu.RLock()
		inst := s.instances[scanID]
		s.instancesMu.RUnlock()
		if inst != nil {
			rec = scanRecordFromInstance(inst)
			inst.mu.RLock()
			scanDir = inst.scanDir
			inst.mu.RUnlock()
		}
		if scanDir == "" || rec == nil {
			http.Error(w, "scan not found", http.StatusNotFound)
			return
		}
	}

	// For PDF, delegate to the existing Python-based handler
	if format == "pdf" {
		s.servePDFReport(w, r, rec, scanDir, scanID)
		return
	}

	// For non-PDF formats, generate in Go and stream directly
	mime := reportFormatMIME[format]
	ext := reportFileExt[format]
	filename := fmt.Sprintf("xalgorix_report_%s%s", scanID, ext)

	w.Header().Set("Content-Type", mime)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", filename))

	switch format {
	case "markdown":
		recon := collectReconReportSummary(rec.Events)
		writeMarkdownReport(w, rec, recon)
	case "sarif":
		writeSARIFReport(w, rec)
	case "csv":
		writeCSVReport(w, rec)
	case "html":
		recon := collectReconReportSummary(rec.Events)
		writeHTMLReport(w, rec, recon)
	}
}

// servePDFReport is the original PDF generation logic, extracted from
// the old handleDownloadReport.
func (s *Server) servePDFReport(w http.ResponseWriter, r *http.Request, rec *ScanRecord, scanDir, scanID string) {
	reportPath, err := s.generateReportAt(rec, scanDir)
	if err != nil {
		log.Printf("Report generation error: %v", err)
		fallbackPath := filepath.Join(scanDir, fmt.Sprintf("xalgorix_report_%s.pdf", scanID))
		if info, statErr := os.Stat(fallbackPath); statErr == nil && info.Mode().IsRegular() {
			reportPath = fallbackPath
		} else {
			http.Error(w, "failed to generate report: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}

	info, err := os.Stat(reportPath)
	if err != nil {
		log.Printf("Report stat failed for %s: %v", reportPath, err)
		http.Error(w, "report not available", http.StatusNotFound)
		return
	}
	if !info.Mode().IsRegular() {
		log.Printf("Report path is not a regular file: %s (mode=%s)", reportPath, info.Mode())
		http.Error(w, "report not available", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"xalgorix_report_%s.pdf\"", scanID))
	http.ServeFile(w, r, reportPath)
}

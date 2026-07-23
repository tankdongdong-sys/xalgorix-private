// Package web — cross-scan vulnerability search and filtering.
//
// F0-2: Provides GET /api/vulns/search which searches across all scan
// records for vulnerabilities matching the supplied criteria.  This is
// the central "single pane of glass" entry point for operators who need
// to triage findings across many scans without opening each one.
package web

import (
	"encoding/json"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// vulnSearchResult is a single vulnerability match with its parent scan
// context attached so the UI can link back to the originating scan.
type vulnSearchResult struct {
	// Vulnerability fields (copied from VulnSummary)
	ID                 string   `json:"id"`
	Title              string   `json:"title"`
	Severity           string   `json:"severity"`
	Target             string   `json:"target,omitempty"`
	Endpoint           string   `json:"endpoint"`
	CVSS               float64  `json:"cvss"`
	CVSSVector         string   `json:"cvss_vector,omitempty"`
	Description        string   `json:"description,omitempty"`
	Impact             string   `json:"impact,omitempty"`
	Method             string   `json:"method,omitempty"`
	CVE                string   `json:"cve,omitempty"`
	CWE                string   `json:"cwe_id,omitempty"`
	OWASP              string   `json:"owasp,omitempty"`
	OWASPCategory      string   `json:"owasp_category,omitempty"`
	Status             string   `json:"status,omitempty"`
	Tags               []string `json:"tags,omitempty"`
	FirstSeen          string   `json:"first_seen,omitempty"`
	LastSeen           string   `json:"last_seen,omitempty"`
	DuplicateCount     int      `json:"duplicate_count,omitempty"`
	Remediation        string   `json:"remediation,omitempty"`
	// Scan context
	ScanID      string `json:"scan_id"`
	ScanName    string `json:"scan_name,omitempty"`
	ScanTarget  string `json:"scan_target"`
	ScanStatus  string `json:"scan_status"`
	ScanStarted string `json:"scan_started"`
}

// vulnSearchResponse wraps search results with metadata.
type vulnSearchResponse struct {
	Results     []vulnSearchResult `json:"results"`
	Total       int                `json:"total"`
	Returned    int                `json:"returned"`
	Offset      int                `json:"offset"`
	Limit       int                `json:"limit"`
	SearchedAt  string             `json:"searched_at"`
	SeverityMap map[string]int     `json:"severity_map,omitempty"` // count per severity
}

// handleVulnSearch handles GET /api/vulns/search.
//
// Query parameters (all optional):
//
//	q           – free-text search across title, description, endpoint, CVE, CWE
//	severity    – comma-separated severity filter (e.g. "critical,high")
//	status      – comma-separated vulnerability status filter (e.g. "open,confirmed")
//	target      – filter by target (substring match, case-insensitive)
//	cwe         – filter by CWE ID (e.g. "CWE-79")
//	cve         – filter by CVE ID (e.g. "CVE-2024-1234")
//	owasp       – filter by OWASP category substring (e.g. "A01")
//	tags        – comma-separated tag filter; vuln must have at least one matching tag
//	min_cvss    – minimum CVSS score (0.0–10.0)
//	max_cvss    – maximum CVSS score (0.0–10.0)
//	scan_status – filter by scan status (e.g. "finished")
//	sort        – sort field: "cvss" (default), "severity", "first_seen", "last_seen"
//	order       – sort order: "desc" (default), "asc"
//	offset      – pagination offset (default 0)
//	limit       – page size (default 50, max 500)
func (s *Server) handleVulnSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}

	q := r.URL.Query()

	// Parse filters
	textQuery := strings.ToLower(strings.TrimSpace(q.Get("q")))
	severities := parseCommaFilter(q.Get("severity"))
	statuses := parseCommaFilter(q.Get("status"))
	targetFilter := strings.ToLower(strings.TrimSpace(q.Get("target")))
	cweFilter := strings.ToLower(strings.TrimSpace(q.Get("cwe")))
	cveFilter := strings.ToLower(strings.TrimSpace(q.Get("cve")))
	owaspFilter := strings.ToLower(strings.TrimSpace(q.Get("owasp")))
	tagFilter := parseCommaFilter(q.Get("tags"))
	scanStatusFilter := strings.ToLower(strings.TrimSpace(q.Get("scan_status")))

	minCVSS := 0.0
	if v := q.Get("min_cvss"); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			minCVSS = f
		}
	}
	maxCVSS := 10.0
	if v := q.Get("max_cvss"); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			maxCVSS = f
		}
	}

	// Pagination
	offset := 0
	if v := q.Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			offset = n
		}
	}
	limit := 50
	if v := q.Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}

	// Sort
	sortField := q.Get("sort")
	if sortField == "" {
		sortField = "cvss"
	}
	sortOrder := q.Get("order")
	if sortOrder == "" {
		sortOrder = "desc"
	}

	// Collect all vulnerabilities across all scans
	var all []vulnSearchResult
	severityMap := make(map[string]int)

	for _, entry := range s.findAllScans() {
		rec := entry.rec

		// Apply scan-level filters
		if scanStatusFilter != "" && strings.ToLower(rec.Status) != scanStatusFilter {
			continue
		}
		// Skip subdomain child scans in cross-scan search (they're
		// accessible through the parent scan).
		if rec.ParentTarget != "" {
			continue
		}

		// Apply instance snapshot for running scans
		snapshotRec := rec
		s.applyInstanceSnapshot(&snapshotRec, false)
		s.attachWildcardSubScans(&snapshotRec)

		for _, vuln := range snapshotRec.Vulns {
			// Apply vulnerability-level filters
			if !matchVulnFilters(vuln, textQuery, severities, statuses,
				targetFilter, cweFilter, cveFilter, owaspFilter,
				tagFilter, minCVSS, maxCVSS) {
				continue
			}

			result := vulnSearchResult{
				ID:             vuln.ID,
				Title:          vuln.Title,
				Severity:       vuln.Severity,
				Target:         vuln.Target,
				Endpoint:       vuln.Endpoint,
				CVSS:           vuln.CVSS,
				CVSSVector:     vuln.CVSSVector,
				Description:    vuln.Description,
				Impact:         vuln.Impact,
				Method:         vuln.Method,
				CVE:            vuln.CVE,
				CWE:            vuln.CWE,
				OWASP:          vuln.OWASP,
				OWASPCategory:  vuln.OWASPCategory,
				Status:         vuln.Status,
				Tags:           vuln.Tags,
				FirstSeen:      vuln.FirstSeen,
				LastSeen:       vuln.LastSeen,
				DuplicateCount: vuln.DuplicateCount,
				Remediation:    vuln.Remediation,
				ScanID:         snapshotRec.ID,
				ScanName:       snapshotRec.Name,
				ScanTarget:     snapshotRec.Target,
				ScanStatus:     snapshotRec.Status,
				ScanStarted:    snapshotRec.StartedAt,
			}
			all = append(all, result)
			severityMap[strings.ToLower(vuln.Severity)]++
		}
	}

	// Sort results
	sortVulnSearchResults(all, sortField, sortOrder)

	// Paginate
	total := len(all)
	end := offset + limit
	if end > total {
		end = total
	}
	if offset > total {
		offset = total
		end = total
	}

	var page []vulnSearchResult
	if offset < end {
		page = all[offset:end]
	} else {
		page = []vulnSearchResult{}
	}

	resp := vulnSearchResponse{
		Results:     page,
		Total:       total,
		Returned:    len(page),
		Offset:      offset,
		Limit:       limit,
		SearchedAt:  time.Now().Format(time.RFC3339),
		SeverityMap: severityMap,
	}

	w.Header().Set("Content-Type", contentTypeJSON)
	json.NewEncoder(w).Encode(resp)
}

// parseCommaFilter splits a comma-separated query param into a set of
// lowercased, trimmed, non-empty strings.
func parseCommaFilter(value string) map[string]bool {
	result := make(map[string]bool)
	for _, part := range strings.Split(value, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		if part != "" {
			result[part] = true
		}
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

// matchVulnFilters checks whether a vulnerability matches all supplied
// filter criteria.  Empty/nil filters are treated as "match all".
func matchVulnFilters(
	vuln VulnSummary,
	textQuery string,
	severities map[string]bool,
	statuses map[string]bool,
	targetFilter string,
	cweFilter string,
	cveFilter string,
	owaspFilter string,
	tagFilter map[string]bool,
	minCVSS, maxCVSS float64,
) bool {
	// Severity filter
	if severities != nil && !severities[strings.ToLower(vuln.Severity)] {
		return false
	}

	// Status filter
	if statuses != nil && !statuses[strings.ToLower(vuln.Status)] {
		return false
	}

	// Target filter (substring, case-insensitive)
	if targetFilter != "" && !strings.Contains(strings.ToLower(vuln.Target), targetFilter) {
		return false
	}

	// CWE filter
	if cweFilter != "" && strings.ToLower(vuln.CWE) != cweFilter {
		return false
	}

	// CVE filter
	if cveFilter != "" && strings.ToLower(vuln.CVE) != cveFilter {
		return false
	}

	// OWASP category filter (substring, case-insensitive)
	if owaspFilter != "" && !strings.Contains(strings.ToLower(vuln.OWASPCategory), owaspFilter) {
		// Also check the OWASP field itself for backward compat
		if !strings.Contains(strings.ToLower(vuln.OWASP), owaspFilter) {
			return false
		}
	}

	// Tag filter — vuln must have at least one matching tag
	if tagFilter != nil {
		matched := false
		for _, tag := range vuln.Tags {
			if tagFilter[strings.ToLower(tag)] {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	// CVSS range filter
	if vuln.CVSS < minCVSS || vuln.CVSS > maxCVSS {
		return false
	}

	// Free-text query — search across title, description, endpoint, CVE, CWE
	if textQuery != "" {
		searchable := strings.Join([]string{
			strings.ToLower(vuln.Title),
			strings.ToLower(vuln.Description),
			strings.ToLower(vuln.Endpoint),
			strings.ToLower(vuln.CVE),
			strings.ToLower(vuln.CWE),
			strings.ToLower(vuln.OWASPCategory),
		}, " ")
		if !strings.Contains(searchable, textQuery) {
			return false
		}
	}

	return true
}

// severityRank maps severity strings to numeric rank for sorting.
func severityRank(sev string) float64 {
	switch strings.ToLower(sev) {
	case "critical":
		return 4.0
	case "high":
		return 3.0
	case "medium":
		return 2.0
	case "low":
		return 1.0
	case "informational", "info":
		return 0.5
	default:
		return 0.0
	}
}

// sortVulnSearchResults sorts results by the specified field and order.
func sortVulnSearchResults(results []vulnSearchResult, field, order string) {
	sort.Slice(results, func(i, j int) bool {
		var less bool
		switch field {
		case "severity":
			less = severityRank(results[i].Severity) > severityRank(results[j].Severity)
		case "first_seen":
			less = results[i].FirstSeen < results[j].FirstSeen
		case "last_seen":
			less = results[i].LastSeen < results[j].LastSeen
		case "cvss":
			fallthrough
		default:
			// Use CVSS if available, otherwise fall back to severity rank
			cvssI := results[i].CVSS
			cvssJ := results[j].CVSS
			if cvssI <= 0 {
				cvssI = severityRank(results[i].Severity) * 2.5 // map 0–4 → 0–10
			}
			if cvssJ <= 0 {
				cvssJ = severityRank(results[j].Severity) * 2.5
			}
			less = cvssI > cvssJ
		}
		if order == "asc" {
			return !less
		}
		return less
	})
}

// handleVulnStats handles GET /api/vulns/stats — returns aggregate
// vulnerability statistics across all scans.  Lightweight alternative to
// /api/vulns/search when the caller only needs counts.
func (s *Server) handleVulnStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}

	type statEntry struct {
		Severity string `json:"severity"`
		Status   string `json:"status"`
		Count    int    `json:"count"`
	}

	severityCounts := make(map[string]int)
	statusCounts := make(map[string]int)
	var totalVulns int
	var totalScans int
	var uniqueCVEs map[string]bool
	var uniqueCWEs map[string]bool
	uniqueCVEs = make(map[string]bool)
	uniqueCWEs = make(map[string]bool)
	maxCVSS := 0.0
	avgCVSS := 0.0
	cvssSum := 0.0

	for _, entry := range s.findAllScans() {
		rec := entry.rec
		if rec.ParentTarget != "" {
			continue
		}
		s.applyInstanceSnapshot(&rec, false)
		s.attachWildcardSubScans(&rec)
		if len(rec.Vulns) == 0 {
			continue
		}
		totalScans++
		for _, vuln := range rec.Vulns {
			totalVulns++
			severityCounts[strings.ToLower(vuln.Severity)]++
			statusCounts[strings.ToLower(vuln.Status)]++
			if vuln.CVE != "" {
				uniqueCVEs[strings.ToUpper(vuln.CVE)] = true
			}
			if vuln.CWE != "" {
				uniqueCWEs[strings.ToUpper(vuln.CWE)] = true
			}
			if vuln.CVSS > maxCVSS {
				maxCVSS = vuln.CVSS
			}
			if vuln.CVSS > 0 {
				cvssSum += vuln.CVSS
			}
		}
	}

	if totalVulns > 0 && cvssSum > 0 {
		// Count only vulns with CVSS > 0 for average
		cvssCount := 0
		for _, entry := range s.findAllScans() {
			rec := entry.rec
			if rec.ParentTarget != "" {
				continue
			}
			for _, vuln := range rec.Vulns {
				if vuln.CVSS > 0 {
					cvssCount++
				}
			}
		}
		if cvssCount > 0 {
			avgCVSS = math.Round(cvssSum/float64(cvssCount)*100) / 100
		}
	}

	w.Header().Set("Content-Type", contentTypeJSON)
	json.NewEncoder(w).Encode(map[string]any{
		"total_vulns":      totalVulns,
		"total_scans":      totalScans,
		"unique_cves":      len(uniqueCVEs),
		"unique_cwes":      len(uniqueCWEs),
		"max_cvss":         math.Round(maxCVSS*100) / 100,
		"avg_cvss":         avgCVSS,
		"severity_counts":  severityCounts,
		"status_counts":    statusCounts,
	})
}

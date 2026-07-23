package web

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// ── Scan comparison types ───────────────────────────────────────────

// ScanComparison is the result of comparing two scans' vulnerabilities.
type ScanComparison struct {
	ScanA       string             `json:"scan_a"`
	ScanB       string             `json:"scan_b"`
	TargetA     string             `json:"target_a"`
	TargetB     string             `json:"target_b"`
	Added       []VulnDiffEntry   `json:"added"`       // vulns in B but not A
	Removed     []VulnDiffEntry   `json:"removed"`     // vulns in A but not B
	Persistent  []VulnDiffEntry   `json:"persistent"`  // vulns in both A and B
	SeverityChanges []SeverityChange `json:"severity_changes"` // vulns present in both but severity changed
	Summary     CompSummary        `json:"summary"`
}

// VulnDiffEntry represents a single vulnerability in a comparison result.
type VulnDiffEntry struct {
	ID        string  `json:"id"`
	Title     string  `json:"title"`
	Severity  string  `json:"severity"`
	Endpoint  string  `json:"endpoint"`
	CVSS      float64 `json:"cvss"`
	CWE       string  `json:"cwe_id,omitempty"`
	OWASP     string  `json:"owasp,omitempty"`
	Status    string  `json:"status,omitempty"`
}

// SeverityChange records a severity shift for a persistent vuln.
type SeverityChange struct {
	Title     string `json:"title"`
	Endpoint  string `json:"endpoint"`
	SeverityA string `json:"severity_a"`
	SeverityB string `json:"severity_b"`
	CVSSA     float64 `json:"cvss_a"`
	CVSSB     float64 `json:"cvss_b"`
}

// CompSummary provides aggregate counts for quick overview.
type CompSummary struct {
	TotalA           int `json:"total_a"`
	TotalB           int `json:"total_b"`
	AddedCount       int `json:"added_count"`
	RemovedCount     int `json:"removed_count"`
	PersistentCount  int `json:"persistent_count"`
	SevChangedCount  int `json:"sev_changed_count"`
	CriticalDelta    int `json:"critical_delta"` // B_critical - A_critical
	HighDelta        int `json:"high_delta"`
	MediumDelta      int `json:"medium_delta"`
	LowDelta         int `json:"low_delta"`
}

// vulnKey returns a dedup key for matching vulns across scans.
// Uses title + endpoint (lowercased) to identify the "same" vulnerability.
func vulnKey(v VulnSummary) string {
	return strings.ToLower(v.Title) + "|" + strings.ToLower(v.Endpoint)
}

// ── GET /api/scans/compare?scan_a=...&scan_b=... ───────────────────

func (s *Server) handleScanCompare(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	scanAID := r.URL.Query().Get("scan_a")
	scanBID := r.URL.Query().Get("scan_b")
	if scanAID == "" || scanBID == "" {
		http.Error(w, "both scan_a and scan_b query parameters are required", http.StatusBadRequest)
		return
	}
	if scanAID == scanBID {
		http.Error(w, "scan_a and scan_b must be different scans", http.StatusBadRequest)
		return
	}

	// Load scan records
	recA, errA := s.loadScanRecordByID(scanAID)
	if errA != nil {
		http.Error(w, fmt.Sprintf("scan_a %q not found", scanAID), http.StatusNotFound)
		return
	}
	recB, errB := s.loadScanRecordByID(scanBID)
	if errB != nil {
		http.Error(w, fmt.Sprintf("scan_b %q not found", scanBID), http.StatusNotFound)
		return
	}

	comp := compareVulns(recA, recB)
	writeJSONStatus(w, http.StatusOK, comp)
}

// loadScanRecordByID finds a scan record by its ID across all scan directories.
func (s *Server) loadScanRecordByID(scanID string) (*ScanRecord, error) {
	entries := s.findAllScans()
	for _, e := range entries {
		if e.rec.ID == scanID {
			return &e.rec, nil
		}
	}
	return nil, fmt.Errorf("not found")
}

// compareVulns performs the core comparison logic.
func compareVulns(a, b *ScanRecord) ScanComparison {
	comp := ScanComparison{
		ScanA:   a.ID,
		ScanB:   b.ID,
		TargetA: a.Target,
		TargetB: b.Target,
	}

	// Build key→vuln maps
	mapA := make(map[string]VulnSummary, len(a.Vulns))
	for _, v := range a.Vulns {
		mapA[vulnKey(v)] = v
	}
	mapB := make(map[string]VulnSummary, len(b.Vulns))
	for _, v := range b.Vulns {
		mapB[vulnKey(v)] = v
	}

	// Severity counts for delta calculation
	sevCountA := severityCounts(a.Vulns)
	sevCountB := severityCounts(b.Vulns)

	// Classify each vuln in B
	for key, vb := range mapB {
		if va, ok := mapA[key]; ok {
			// Present in both
			entry := toDiffEntry(vb)
			comp.Persistent = append(comp.Persistent, entry)
			// Check severity change
			if va.Severity != vb.Severity || va.CVSS != vb.CVSS {
				comp.SeverityChanges = append(comp.SeverityChanges, SeverityChange{
					Title:     vb.Title,
					Endpoint:  vb.Endpoint,
					SeverityA: va.Severity,
					SeverityB: vb.Severity,
					CVSSA:     va.CVSS,
					CVSSB:     vb.CVSS,
				})
			}
		} else {
			// New in B (added)
			comp.Added = append(comp.Added, toDiffEntry(vb))
		}
	}

	// Check for removed (in A but not B)
	for key, va := range mapA {
		if _, ok := mapB[key]; !ok {
			comp.Removed = append(comp.Removed, toDiffEntry(va))
		}
	}

	// Sort for stable output
	sortDiffEntries(comp.Added)
	sortDiffEntries(comp.Removed)
	sortDiffEntries(comp.Persistent)
	sort.Slice(comp.SeverityChanges, func(i, j int) bool {
		return comp.SeverityChanges[i].Title < comp.SeverityChanges[j].Title
	})

	// Summary
	comp.Summary = CompSummary{
		TotalA:          len(a.Vulns),
		TotalB:          len(b.Vulns),
		AddedCount:      len(comp.Added),
		RemovedCount:    len(comp.Removed),
		PersistentCount: len(comp.Persistent),
		SevChangedCount: len(comp.SeverityChanges),
		CriticalDelta:   sevCountB["critical"] - sevCountA["critical"],
		HighDelta:       sevCountB["high"] - sevCountA["high"],
		MediumDelta:     sevCountB["medium"] - sevCountA["medium"],
		LowDelta:        sevCountB["low"] - sevCountA["low"],
	}

	return comp
}

func toDiffEntry(v VulnSummary) VulnDiffEntry {
	return VulnDiffEntry{
		ID:       v.ID,
		Title:    v.Title,
		Severity: v.Severity,
		Endpoint: v.Endpoint,
		CVSS:     v.CVSS,
		CWE:      v.CWE,
		OWASP:    v.OWASP,
		Status:   v.Status,
	}
}

func sortDiffEntries(entries []VulnDiffEntry) {
	sort.Slice(entries, func(i, j int) bool {
		ri := severityRank(entries[i].Severity)
		rj := severityRank(entries[j].Severity)
		if ri != rj {
			return ri > rj // higher severity first
		}
		return entries[i].Title < entries[j].Title
	})
}

func severityCounts(vulns []VulnSummary) map[string]int {
	m := make(map[string]int)
	for _, v := range vulns {
		m[strings.ToLower(v.Severity)]++
	}
	return m
}

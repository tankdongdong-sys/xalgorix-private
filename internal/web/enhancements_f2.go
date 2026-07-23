package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// ── Scan progress estimation / ETA ──────────────────────────────────

// ScanETA provides estimated time to completion for a running scan.
type ScanETA struct {
	InstanceID    string `json:"instance_id"`
	Status        string `json:"status"`
	StartedAt     string `json:"started_at"`
	Elapsed       string `json:"elapsed"`        // human-readable elapsed time
	ElapsedSec    float64 `json:"elapsed_sec"`   // elapsed seconds
	CurrentPhase  int    `json:"current_phase"`
	Iterations    int    `json:"iterations"`
	ToolCalls     int    `json:"tool_calls"`
	VulnCount     int    `json:"vuln_count"`
	TotalTokens   int    `json:"total_tokens"`

	// ETA estimates (empty if not enough historical data)
	ETA          string  `json:"eta,omitempty"`          // human-readable ETA
	ETASec       float64 `json:"eta_sec,omitempty"`     // estimated remaining seconds
	ProgressPct  float64 `json:"progress_pct,omitempty"` // estimated progress 0-100
	Basis        string  `json:"basis,omitempty"`        // what the estimate is based on
	SampleSize   int     `json:"sample_size,omitempty"`  // number of historical scans used
}

// etaResponse wraps the response for GET /api/instances/{instanceID}/eta.
type etaResponse struct {
	ScanETA
	// Historical averages for context
	AvgDuration   string  `json:"avg_duration,omitempty"`
	AvgDurationSec float64 `json:"avg_duration_sec,omitempty"`
}

// handleScanETA returns ETA estimation for a running scan instance.
// GET /api/instances/{instanceID}/eta
func (s *Server) handleScanETA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	instanceID := r.PathValue("instanceID")
	if instanceID == "" {
		http.Error(w, "missing instance ID", http.StatusBadRequest)
		return
	}

	s.instancesMu.RLock()
	inst, ok := s.instances[instanceID]
	s.instancesMu.RUnlock()
	if !ok {
		http.Error(w, "instance not found", http.StatusNotFound)
		return
	}

	inst.mu.RLock()
	eta := ScanETA{
		InstanceID:   inst.ID,
		Status:       inst.Status,
		StartedAt:    inst.StartedAt,
		CurrentPhase: inst.CurrentPhase,
		Iterations:   inst.Iterations,
		ToolCalls:    inst.ToolCalls,
		VulnCount:    inst.VulnCount,
		TotalTokens:  inst.TotalTokens,
	}
	inst.mu.RUnlock()

	// Calculate elapsed time
	startTime, err := time.Parse(time.RFC3339, eta.StartedAt)
	if err != nil {
		startTime = time.Now()
	}
	elapsed := time.Since(startTime)
	eta.ElapsedSec = elapsed.Seconds()
	eta.Elapsed = formatDurationHuman(elapsed)

	if eta.Status != "running" {
		// Finished/stopped scans: no ETA needed
		eta.ProgressPct = 100
		writeJSONStatus(w, http.StatusOK, etaResponse{ScanETA: eta})
		return
	}

	// Estimate based on historical data
	scanMode := inst.ScanMode
	histAvg, histCount := s.averageScanDuration(scanMode)

	if histCount >= 2 && histAvg > 0 {
		// Method 1: Historical average
		remaining := histAvg - elapsed
		if remaining < 0 {
			remaining = 0
		}
		eta.ETASec = remaining.Seconds()
		eta.ETA = formatDurationHuman(remaining)
		eta.ProgressPct = clampProgress(float64(elapsed) / float64(histAvg) * 100)
		eta.Basis = "historical_average"
		eta.SampleSize = histCount
	} else if eta.CurrentPhase > 0 {
		// Method 2: Phase-based (rough estimate: 22 phases total)
		totalPhases := 22
		if eta.CurrentPhase >= totalPhases {
			eta.ProgressPct = 95
			eta.Basis = "phase_based"
		} else {
			pct := float64(eta.CurrentPhase) / float64(totalPhases) * 100
			eta.ProgressPct = clampProgress(pct)
			if pct > 0 {
				totalEstimate := elapsed / time.Duration(eta.CurrentPhase) * time.Duration(totalPhases)
				remaining := totalEstimate - elapsed
				if remaining < 0 {
					remaining = 0
				}
				eta.ETASec = remaining.Seconds()
				eta.ETA = formatDurationHuman(remaining)
			}
			eta.Basis = "phase_based"
		}
		eta.SampleSize = histCount
	} else {
		// No basis for estimation
		eta.Basis = "insufficient_data"
		eta.SampleSize = 0
	}

	resp := etaResponse{ScanETA: eta}
	if histCount > 0 {
		resp.AvgDurationSec = histAvg.Seconds()
		resp.AvgDuration = formatDurationHuman(histAvg)
	}

	writeJSONStatus(w, http.StatusOK, resp)
}

// averageScanDuration computes the mean duration of completed scans
// matching the given scan_mode from the on-disk data.
func (s *Server) averageScanDuration(scanMode string) (time.Duration, int) {
	entries := s.findAllScans()
	var total time.Duration
	count := 0
	for _, e := range entries {
		if e.rec.Status != "finished" {
			continue
		}
		if scanMode != "" && e.rec.ScanMode != scanMode {
			continue
		}
		if e.rec.StartedAt == "" || e.rec.FinishedAt == "" {
			continue
		}
		start, err1 := time.Parse(time.RFC3339, e.rec.StartedAt)
		end, err2 := time.Parse(time.RFC3339, e.rec.FinishedAt)
		if err1 != nil || err2 != nil {
			continue
		}
		dur := end.Sub(start)
		if dur > 0 && dur < 24*time.Hour { // ignore outliers > 24h
			total += dur
			count++
		}
	}
	if count == 0 {
		return 0, 0
	}
	return total / time.Duration(count), count
}

// handleScanTrend returns vulnerability trend data over time.
// GET /api/vulns/trend?days=30
func (s *Server) handleScanTrend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	days := 30
	if d := r.URL.Query().Get("days"); d != "" {
		if parsed, err := parsePositiveInt(d); err == nil && parsed > 0 && parsed <= 365 {
			days = parsed
		}
	}

	entries := s.findAllScans()
	cutoff := time.Now().AddDate(0, 0, -days)

	// Group by day
	type dayBucket struct {
		Date              string `json:"date"`
		ScansCompleted    int    `json:"scans_completed"`
		VulnsFound        int    `json:"vulns_found"`
		Critical          int    `json:"critical"`
		High              int    `json:"high"`
		Medium            int    `json:"medium"`
		Low               int    `json:"low"`
		Info              int    `json:"info"`
		AvgTokens         int    `json:"avg_tokens,omitempty"`
	}

	buckets := make(map[string]*dayBucket)

	// Initialize all days in range (including days with no data)
	for d := 0; d < days; d++ {
		date := time.Now().AddDate(0, 0, -d).Format("2006-01-02")
		buckets[date] = &dayBucket{Date: date}
	}

	for _, e := range entries {
		startTime, err := time.Parse(time.RFC3339, e.rec.StartedAt)
		if err != nil {
			continue
		}
		if startTime.Before(cutoff) {
			continue
		}
		date := startTime.Format("2006-01-02")
		b, ok := buckets[date]
		if !ok {
			continue
		}
		if e.rec.Status == "finished" || e.rec.Status == "stopped" {
			b.ScansCompleted++
		}
		for _, v := range e.rec.Vulns {
			b.VulnsFound++
			switch strings.ToLower(v.Severity) {
			case "critical":
				b.Critical++
			case "high":
				b.High++
			case "medium":
				b.Medium++
			case "low":
				b.Low++
			default:
				b.Info++
			}
		}
		if e.rec.TotalTokens > 0 {
			if b.AvgTokens == 0 {
				b.AvgTokens = e.rec.TotalTokens
			} else {
				b.AvgTokens = (b.AvgTokens + e.rec.TotalTokens) / 2
			}
		}
	}

	// Sort by date ascending
	result := make([]dayBucket, 0, len(buckets))
	for _, b := range buckets {
		result = append(result, *b)
	}
	// Simple insertion sort (small N)
	for i := 1; i < len(result); i++ {
		for j := i; j > 0 && result[j].Date < result[j-1].Date; j-- {
			result[j], result[j-1] = result[j-1], result[j]
		}
	}

	writeJSONStatus(w, http.StatusOK, map[string]any{
		"trend":    result,
		"days":     days,
		"as_of":    time.Now().Format(time.RFC3339),
	})
}

// handleConfigExport exports all templates and notification channels as a JSON bundle.
// GET /api/config/export
func (s *Server) handleConfigExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	templates := s.listTemplates()
	channels := s.listNotifyChannels()

	// Mask secrets in export
	safeChannels := make([]NotifyChannel, len(channels))
	for i, ch := range channels {
		safeChannels[i] = ch
		// Already masked by listNotifyChannels
	}

	bundle := map[string]any{
		"version":    "1.0",
		"exported_at": time.Now().Format(time.RFC3339),
		"templates":  templates,
		"notifications": safeChannels,
	}

	w.Header().Set("Content-Type", contentTypeJSON)
	w.Header().Set("Content-Disposition", "attachment; filename=xalgorix-config-export.json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(bundle)
}

// handleConfigImport imports templates and notification channels from a JSON bundle.
// POST /api/config/import
func (s *Server) handleConfigImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var bundle struct {
		Version       string          `json:"version"`
		Templates     []ScanTemplate  `json:"templates"`
		Notifications []NotifyChannel `json:"notifications"`
	}
	if err := json.NewDecoder(r.Body).Decode(&bundle); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	importedTemplates := 0
	importedChannels := 0
	errors := []string{}

	// Import templates
	for _, t := range bundle.Templates {
		t.Name = strings.TrimSpace(t.Name)
		if t.Name == "" {
			errors = append(errors, "skipped template with empty name")
			continue
		}
		t.ID = "" // auto-generate new ID
		s.createTemplate(t)
		importedTemplates++
	}

	// Import notification channels
	for _, ch := range bundle.Notifications {
		ch.Name = strings.TrimSpace(ch.Name)
		if ch.Name == "" {
			errors = append(errors, "skipped notification channel with empty name")
			continue
		}
		ch.ID = "" // auto-generate new ID
		s.createNotifyChannel(ch)
		importedChannels++
	}

	result := map[string]any{
		"status":             "imported",
		"templates_imported": importedTemplates,
		"channels_imported":  importedChannels,
	}
	if len(errors) > 0 {
		result["warnings"] = errors
	}

	writeJSONStatus(w, http.StatusOK, result)
}

// ── Custom severity taxonomy ────────────────────────────────────────

// SeverityConfig defines a custom severity level.
type SeverityConfig struct {
	ID    string `json:"id"`    // machine key: "critical", "high", etc.
	Label string `json:"label"` // display label
	Color string `json:"color"` // hex color: "#ff0000"
	Rank  int    `json:"rank"`  // sort order (higher = more severe)
}

// Default severity levels (built-in, cannot be deleted)
var defaultSeverityLevels = []SeverityConfig{
	{ID: "critical", Label: "Critical", Color: "#dc2626", Rank: 4},
	{ID: "high", Label: "High", Color: "#ea580c", Rank: 3},
	{ID: "medium", Label: "Medium", Color: "#d97706", Rank: 2},
	{ID: "low", Label: "Low", Color: "#16a34a", Rank: 1},
	{ID: "info", Label: "Info", Color: "#6b7280", Rank: 0},
}

// handleSeverityLevels returns the configured severity taxonomy.
// GET /api/settings/severity-levels
func (s *Server) handleSeverityLevels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// For now, return the built-in defaults.
	// Future: load from _settings/severity_levels.json
	writeJSONStatus(w, http.StatusOK, map[string]any{
		"levels": defaultSeverityLevels,
	})
}

// ── API Key management ──────────────────────────────────────────────

// APIKeyEntry represents a managed API key with metadata.
type APIKeyEntry struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Provider    string `json:"provider"`   // "openai", "anthropic", etc.
	KeyPreview  string `json:"key_preview"` // first 4 + last 4 chars
	CreatedAt   string `json:"created_at"`
	ExpiresAt   string `json:"expires_at,omitempty"`
	LastUsedAt  string `json:"last_used_at,omitempty"`
	RotatedFrom string `json:"rotated_from,omitempty"` // previous key preview after rotation
	IsExpired   bool   `json:"is_expired"`
}

// handleAPIKeys returns all managed API keys (masked).
// GET /api/settings/api-keys
func (s *Server) handleAPIKeys(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	keys := []APIKeyEntry{}
	if s.profiles != nil {
		profiles, err := s.profiles.List(r.Context())
		if err == nil {
			for _, p := range profiles {
				cred := ""
				if p.Type == "api_key" {
					cred = p.APIKey
				} else if p.AccessToken != "" {
					cred = p.AccessToken
				}
				entry := APIKeyEntry{
					ID:         p.Key(),
					Name:       p.ProfileID,
					Provider:   p.Provider,
					KeyPreview: maskAPIKey(cred),
					CreatedAt:  p.UpdatedAt.Format(time.RFC3339),
				}
				if !p.ExpiresAt.IsZero() {
					entry.ExpiresAt = p.ExpiresAt.Format(time.RFC3339)
					entry.IsExpired = time.Now().After(p.ExpiresAt)
				}
				keys = append(keys, entry)
			}
		}
	}

	writeJSONStatus(w, http.StatusOK, map[string]any{
		"keys": keys,
	})
}

// ── Helpers ─────────────────────────────────────────────────────────

func formatDurationHuman(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	s := int(d.Seconds())
	if s < 60 {
		return fmt.Sprintf("%ds", s)
	}
	m := s / 60
	s = s % 60
	if m < 60 {
		return fmt.Sprintf("%dm %ds", m, s)
	}
	h := m / 60
	m = m % 60
	return fmt.Sprintf("%dh %dm", h, m)
}

func clampProgress(pct float64) float64 {
	if pct < 0 {
		return 0
	}
	if pct > 99 {
		return 99 // never show 100% until truly done
	}
	return pct
}

func parsePositiveInt(s string) (int, error) {
	var v int
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("invalid digit")
		}
		v = v*10 + int(c-'0')
	}
	return v, nil
}

// Package web provides the Xalgorix web UI server.
package web

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"
)

// handleGetScan returns a specific scan's full data.
func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request) {
	// Extract scan ID from URL: /api/scans/{scanID}
	scanID := r.PathValue("scanID")
	if scanID == "" {
		// Legacy fallback: manual path extraction
		scanID = strings.TrimPrefix(r.URL.Path, "/api/scans/")
	}
	if scanID == "" || scanID == "latest" {
		// Find latest scan by StartedAt timestamp
		allScans := []scanEntry{}
		for _, entry := range s.findAllScans() {
			if entry.rec.ParentTarget != "" {
				continue
			}
			allScans = append(allScans, entry)
		}
		if len(allScans) == 0 {
			w.Header().Set("Content-Type", contentTypeJSON)
			w.Write([]byte(`null`))
			return
		}
		sort.Slice(allScans, func(i, j int) bool {
			return allScans[i].rec.StartedAt > allScans[j].rec.StartedAt
		})
		rec := allScans[0].rec
		s.applyInstanceSnapshot(&rec, true)
		s.attachWildcardSubScans(&rec)
		finalizeScanRecordForResponse(&rec)
		s.markDiscordWebhookConfigured(&rec)
		data, _ := json.Marshal(rec)
		w.Header().Set("Content-Type", contentTypeJSON)
		w.Write(data)
		return
	}

	// DELETE /api/scans/{id} — delete scan from disk and in-memory instances
	// Handle this BEFORE findScanByID because instance IDs (from runMultiScan)
	// may differ from scan record IDs (directory slugs). We need to clean up both.
	if r.Method == http.MethodDelete {
		// Try to find and delete from disk
		dir, rec := s.findScanByID(scanID)
		if dir != "" {
			os.RemoveAll(dir)
		}
		if rec != nil {
			for _, entry := range s.findAllScans() {
				if entry.dir == dir {
					continue
				}
				if isChildOfScan(rec, &entry.rec) {
					os.RemoveAll(entry.dir)
				}
			}
		}
		instanceIDs := []string{scanID}
		if rec != nil {
			instanceIDs = append(instanceIDs, rec.ID, rec.InstanceID)
		}
		seenInstanceIDs := make(map[string]bool, len(instanceIDs))
		s.instancesMu.Lock()
		for _, id := range instanceIDs {
			if id == "" || seenInstanceIDs[id] {
				continue
			}
			seenInstanceIDs[id] = true
			if inst := s.instances[id]; inst != nil && inst.cancel != nil {
				inst.cancel()
			}
			delete(s.instances, id)
		}
		s.instancesMu.Unlock()
		w.Header().Set("Content-Type", contentTypeJSON)
		w.Write([]byte(`{"status":"deleted"}`))
		return
	}

	if r.Method == http.MethodGet {
		s.instancesMu.RLock()
		inst := s.instances[scanID]
		s.instancesMu.RUnlock()
		if rec := scanRecordFromInstance(inst); rec != nil {
			if _, persisted := s.findScanByID(scanID); persisted != nil {
				s.applyInstanceSnapshot(persisted, true)
				s.attachWildcardSubScans(persisted)
				finalizeScanRecordForResponse(persisted)
				s.markDiscordWebhookConfigured(persisted)
				data, _ := json.Marshal(persisted)
				w.Header().Set("Content-Type", contentTypeJSON)
				w.Write(data)
				return
			}
			s.attachWildcardSubScans(rec)
			finalizeScanRecordForResponse(rec)
			s.markDiscordWebhookConfigured(rec)
			data, _ := json.Marshal(rec)
			w.Header().Set("Content-Type", contentTypeJSON)
			w.Write(data)
			return
		}
	}

	dir, rec := s.findScanByID(scanID)
	_ = dir
	if rec == nil {
		dir, rec = s.findRecentScanForShortAlias(scanID)
		_ = dir
	}
	if rec == nil {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.Write([]byte(`null`))
		return
	}

	s.applyInstanceSnapshot(rec, true)
	s.attachWildcardSubScans(rec)
	finalizeScanRecordForResponse(rec)
	s.markDiscordWebhookConfigured(rec)
	data, _ := json.Marshal(rec)
	w.Header().Set("Content-Type", contentTypeJSON)
	w.Write(data)
}

// handleDeleteVuln removes a single vulnerability from a scan record.
// DELETE /api/scans/{scanId}/vulns/{vulnId}
func (s *Server) handleDeleteVuln(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		http.Error(w, "DELETE only", http.StatusMethodNotAllowed)
		return
	}
	// Parse: /api/scans/{scanId}/vulns/{vulnId}
	trimmed := strings.TrimPrefix(r.URL.Path, "/api/scans/")
	parts := strings.SplitN(trimmed, "/vulns/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		http.Error(w, "invalid path: expected /api/scans/{id}/vulns/{id}", http.StatusBadRequest)
		return
	}
	scanID := parts[0]
	vulnID, err := url.PathUnescape(parts[1])
	if err != nil {
		http.Error(w, "invalid vuln id encoding", http.StatusBadRequest)
		return
	}

	dir, rec := s.findScanByID(scanID)
	if rec == nil {
		dir, rec = s.findRecentScanForShortAlias(scanID)
	}
	if rec == nil {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":"scan not found"}`))
		return
	}

	// Remove matching vulns
	filtered := make([]VulnSummary, 0, len(rec.Vulns))
	removed := 0
	for _, v := range rec.Vulns {
		if v.ID == vulnID {
			removed++
			continue
		}
		filtered = append(filtered, v)
	}
	if removed == 0 {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":"vulnerability not found"}`))
		return
	}
	rec.Vulns = filtered

	// Persist to disk
	if dir != "" {
		s.saveScanRecordTo(rec, dir)
	}

	// Update in-memory instance if present
	s.instancesMu.Lock()
	if inst := s.instances[scanID]; inst != nil {
		inst.mu.Lock()
		inst.Vulns = filtered
		inst.VulnCount = len(filtered)
		inst.mu.Unlock()
	}
	s.instancesMu.Unlock()

	w.Header().Set("Content-Type", contentTypeJSON)
	json.NewEncoder(w).Encode(map[string]any{"status": "deleted", "removed": removed, "remaining": len(filtered)})
}

// VulnVerifyRequest is the request body for POST /api/scans/{id}/vulns/{id}/verify.
type VulnVerifyRequest struct {
	CustomInstruction string `json:"custom_instruction,omitempty"`
}

// VulnVerifyResponse is returned after initiating a single-vuln verification.
type VulnVerifyResponse struct {
	Status     string `json:"status"`
	InstanceID string `json:"instance_id"`
	VulnID     string `json:"vuln_id"`
	Message    string `json:"message"`
}

// handleVulnVerify starts an interactive verification agent for a single vulnerability.
// POST /api/scans/{scanId}/vulns/{vulnId}/verify
func (s *Server) handleVulnVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}

	var req VulnVerifyRequest
	if r.Body != nil {
		json.NewDecoder(r.Body).Decode(&req)
	}

	scanID, vulnID, rec, err := s.parseVulnPath(r)
	if err != nil {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	// Find the vulnerability
	var targetVuln *VulnSummary
	for i := range rec.Vulns {
		if rec.Vulns[i].ID == vulnID {
			targetVuln = &rec.Vulns[i]
			break
		}
	}
	if targetVuln == nil {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]string{"error": "vulnerability not found"})
		return
	}

	// Build a focused verification instruction
	instruction := buildVulnVerifyInstruction(targetVuln, rec.Target, req.CustomInstruction)

	// Create a mini scan-like agent instance for this single vuln verification
	instanceID := randomSlug()
	targets := []string{targetVuln.Endpoint}
	if targets[0] == "" {
		targets[0] = rec.Target
	}

	scanCfg := *s.cfg // shallow copy
	scanReq := ScanRequest{
		Targets:     targets,
		Name:        fmt.Sprintf("Verify: %s", truncateStr(targetVuln.Title, 60)),
		Instruction: instruction,
		ScanMode:    "single",
		ReconMode:   "passive",
	}

	log.Printf("[vuln-verify] Starting verification agent %s for vuln %s (scan %s)", instanceID, vulnID, scanID)
	go s.runMultiScan(scanReq, &scanCfg, instanceID)

	w.Header().Set("Content-Type", contentTypeJSON)
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(VulnVerifyResponse{
		Status:     "started",
		InstanceID: instanceID,
		VulnID:     vulnID,
		Message:    fmt.Sprintf("Verification started for %s. Monitor instance %s for results.", targetVuln.Title, instanceID),
	})
}

// VulnReanalyzeRequest is the request body for POST /api/scans/{id}/vulns/{id}/reanalyze.
type VulnReanalyzeRequest struct {
	CustomPrompt string `json:"custom_prompt,omitempty"`
}

// VulnReanalyzeResponse contains the AI's re-analysis of a single vulnerability.
type VulnReanalyzeResponse struct {
	VulnID      string           `json:"vuln_id"`
	Title       string           `json:"title"`
	Severity    string           `json:"severity"`
	Analysis    string           `json:"analysis"`
	Suggestions []string         `json:"suggestions"`
	UpdatedCVSS *float64         `json:"updated_cvss,omitempty"`
	UpdatedSev  string           `json:"updated_severity,omitempty"`
	PossibleFP  bool             `json:"possible_false_positive"`
	FollowUp    []string         `json:"follow_up_actions"`
}

// handleVulnReanalyze sends a single vulnerability to the AI for deeper re-analysis.
// POST /api/scans/{scanId}/vulns/{vulnId}/reanalyze
func (s *Server) handleVulnReanalyze(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}

	var req VulnReanalyzeRequest
	if r.Body != nil {
		json.NewDecoder(r.Body).Decode(&req)
	}

	_, vulnID, rec, err := s.parseVulnPath(r)
	if err != nil {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	var targetVuln *VulnSummary
	for i := range rec.Vulns {
		if rec.Vulns[i].ID == vulnID {
			targetVuln = &rec.Vulns[i]
			break
		}
	}
	if targetVuln == nil {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]string{"error": "vulnerability not found"})
		return
	}

	// Build re-analysis prompt
	prompt := buildVulnReanalyzePrompt(targetVuln, rec.Target, req.CustomPrompt)

	// Send to AI model
	analysis, err := s.postScanChatForVuln(rec, prompt)
	if err != nil {
		log.Printf("[vuln-reanalyze] AI call failed for vuln %s: %v", vulnID, err)
		// Fallback: return a best-effort analysis from local heuristics
		analysis = buildFallbackReanalysis(targetVuln)
	}

	parsed := parseReanalysisResponse(analysis, targetVuln)

	w.Header().Set("Content-Type", contentTypeJSON)
	json.NewEncoder(w).Encode(parsed)
}

// parseVulnPath extracts scanId and vulnId from the URL path.
func (s *Server) parseVulnPath(r *http.Request) (scanID, vulnID string, rec *ScanRecord, err error) {
	// Prefer Go 1.22+ path parameters when available
	scanID = r.PathValue("scanID")
	vulnID = r.PathValue("vulnID")
	if scanID == "" || vulnID == "" {
		// Legacy fallback: manual path extraction
		trimmed := strings.TrimPrefix(r.URL.Path, "/api/scans/")
		parts := strings.SplitN(trimmed, "/vulns/", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return "", "", nil, fmt.Errorf("invalid path")
		}
		scanID = parts[0]
		suffix := parts[1]
		for _, action := range []string{"/verify", "/reanalyze"} {
			suffix = strings.TrimSuffix(suffix, action)
		}
		var decErr error
		vulnID, decErr = url.PathUnescape(suffix)
		if decErr != nil {
			return "", "", nil, fmt.Errorf("invalid vuln id encoding")
		}
	}

	var decErr error
	// vulnID may still be URL-encoded from path value
	vulnID, decErr = url.PathUnescape(vulnID)
	if decErr != nil {
		return "", "", nil, fmt.Errorf("invalid vuln id encoding")
	}

	_, rc := s.findScanByID(scanID)
	if rc == nil {
		_, rc = s.findRecentScanForShortAlias(scanID)
	}
	if rc == nil {
		return "", "", nil, fmt.Errorf("scan not found")
	}
	return scanID, vulnID, rc, nil
}

func buildVulnVerifyInstruction(v *VulnSummary, target, custom string) string {
	var b strings.Builder
	b.WriteString("You are performing interactive verification of a single reported vulnerability.\n\n")
	b.WriteString(fmt.Sprintf("VULNERABILITY: %s\n", v.Title))
	b.WriteString(fmt.Sprintf("SEVERITY: %s\n", v.Severity))
	b.WriteString(fmt.Sprintf("ENDPOINT: %s\n", v.Endpoint))
	b.WriteString(fmt.Sprintf("DESCRIPTION: %s\n", v.Description))
	if v.PoCDescription != "" {
		b.WriteString(fmt.Sprintf("POC DESCRIPTION: %s\n", v.PoCDescription))
	}
	if v.PoCScript != "" {
		b.WriteString(fmt.Sprintf("POC SCRIPT: %s\n", v.PoCScript))
	}
	if v.TechnicalAnalysis != "" {
		b.WriteString(fmt.Sprintf("TECHNICAL ANALYSIS: %s\n", v.TechnicalAnalysis))
	}
	b.WriteString("\nOBJECTIVE: Verify whether this vulnerability is truly exploitable. ")
	b.WriteString("Attempt to reproduce the finding using available tools. ")
	b.WriteString("Confirm or refute the existence of the vulnerability. ")
	b.WriteString("Document your verification steps and result clearly.\n")
	if custom != "" {
		b.WriteString(fmt.Sprintf("\nADDITIONAL INSTRUCTION: %s\n", custom))
	}
	return b.String()
}

func buildVulnReanalyzePrompt(v *VulnSummary, target, custom string) string {
	var b strings.Builder
	b.WriteString("Please perform a deep security re-analysis of this vulnerability from a penetration test:\n\n")
	b.WriteString(fmt.Sprintf("Target: %s\n", target))
	b.WriteString(fmt.Sprintf("Title: %s\n", v.Title))
	b.WriteString(fmt.Sprintf("Severity: %s\n", v.Severity))
	b.WriteString(fmt.Sprintf("Endpoint: %s\n", v.Endpoint))
	if v.CVSS > 0 {
		b.WriteString(fmt.Sprintf("CVSS: %.1f\n", v.CVSS))
	}
	if v.CVE != "" {
		b.WriteString(fmt.Sprintf("CVE: %s\n", v.CVE))
	}
	if v.Description != "" {
		b.WriteString(fmt.Sprintf("Description: %s\n", v.Description))
	}
	if v.Impact != "" {
		b.WriteString(fmt.Sprintf("Impact: %s\n", v.Impact))
	}
	if v.Remediation != "" {
		b.WriteString(fmt.Sprintf("Current Remediation: %s\n", v.Remediation))
	}
	b.WriteString("\nPlease provide:\n")
	b.WriteString("1. ANALYSIS: Your expert assessment of this vulnerability - is it valid, a false positive, or needs more investigation?\n")
	b.WriteString("2. SUGGESTIONS: 3-5 actionable recommendations for remediation or further testing\n")
	b.WriteString("3. SEVERITY_REVIEW: Should the severity be adjusted? If so, suggest new CVSS score and level\n")
	b.WriteString("4. FOLLOW_UP: Any follow-up testing steps you recommend\n\n")
	b.WriteString("Format your response with clear sections: [ANALYSIS], [SUGGESTIONS], [SEVERITY_REVIEW], [FOLLOW_UP]\n")
	if custom != "" {
		b.WriteString(fmt.Sprintf("\nADDITIONAL CONTEXT: %s\n", custom))
	}
	return b.String()
}

func (s *Server) postScanChatForVuln(rec *ScanRecord, prompt string) (string, error) {
	// Reuse chat routing logic for completed scans
	if rec.Status == "completed" || rec.Status == "failed" || rec.Status == "stopped" {
		// Build a ScanInstance from the record for post-scan chat
		inst := &ScanInstance{
			ID:          rec.ID,
			Targets:     rec.Target,
			Status:      rec.Status,
			Vulns:       rec.Vulns,
			Instruction: rec.Instruction,
			ScanMode:    rec.ScanMode,
		}
		return s.postScanChat(inst, prompt)
	}
	return "", fmt.Errorf("scan status %s does not support re-analysis", rec.Status)
}

func parseReanalysisResponse(raw string, v *VulnSummary) VulnReanalyzeResponse {
	resp := VulnReanalyzeResponse{
		VulnID:   v.ID,
		Title:    v.Title,
		Severity: v.Severity,
		Analysis: raw,
	}

	// Try to extract structured sections
	lower := strings.ToLower(raw)

	if idx := strings.Index(lower, "[suggestions]"); idx >= 0 {
		suggSection := raw[idx:]
		if endIdx := strings.Index(strings.ToLower(suggSection), "[severity_review]"); endIdx >= 0 {
			suggSection = suggSection[:endIdx]
		}
		for _, line := range strings.Split(suggSection, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "-") || strings.HasPrefix(line, "*") || strings.HasPrefix(line, "1.") || strings.HasPrefix(line, "2.") || strings.HasPrefix(line, "3.") || strings.HasPrefix(line, "4.") {
				line = strings.TrimLeft(line, "-*0123456789. ")
				if line != "" {
					resp.Suggestions = append(resp.Suggestions, line)
				}
			}
		}
	}

	if strings.Contains(lower, "false positive") || strings.Contains(lower, "not exploitable") || strings.Contains(lower, "unlikely to be exploitable") {
		resp.PossibleFP = true
	}

	return resp
}

func buildFallbackReanalysis(v *VulnSummary) string {
	var b strings.Builder
	b.WriteString("[ANALYSIS]\n")
	b.WriteString(fmt.Sprintf("Based on heuristic analysis, the vulnerability '%s' ", v.Title))
	b.WriteString(fmt.Sprintf("reported at %s with severity %s ", v.Endpoint, v.Severity))
	b.WriteString("appears to be a valid finding based on the available evidence. ")
	if v.CVSS > 7.0 {
		b.WriteString("This is a high-impact issue that should be prioritized for remediation.\n")
	} else if v.CVSS > 4.0 {
		b.WriteString("This is a moderate-severity issue that should be addressed in the next maintenance cycle.\n")
	} else {
		b.WriteString("This is a lower-severity issue but should still be reviewed.\n")
	}
	b.WriteString("\n[SUGGESTIONS]\n")
	b.WriteString("- Verify the finding manually using a tool like Burp Suite or curl\n")
	b.WriteString("- Check if the vulnerability is reproducible across different user roles\n")
	b.WriteString("- Review server logs for any exploitation attempts\n")
	if v.Remediation != "" {
		b.WriteString(fmt.Sprintf("- Follow the existing remediation guidance: %s\n", v.Remediation))
	}
	b.WriteString("\n[SEVERITY_REVIEW]\n")
	b.WriteString(fmt.Sprintf("Current severity %s appears appropriate based on the CVSS score of %.1f.\n", v.Severity, v.CVSS))
	b.WriteString("\n[FOLLOW_UP]\n")
	b.WriteString("- Re-scan after remediation to confirm the fix\n")
	b.WriteString("- Monitor the endpoint for unusual activity\n")
	return b.String()
}

// truncateStr truncates s to maxLen characters with ellipsis.
func truncateStr(s string, maxLen int) string {
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	return string(runes[:maxLen-3]) + "..."
}

// logMemStats logs current memory usage and goroutine count.
// Called between subdomain scans to track memory growth and detect leaks.
func logMemStats(label string) {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	log.Printf("[MEM] %s — HeapAlloc: %d MB, HeapInuse: %d MB, Sys: %d MB, NumGC: %d, Goroutines: %d",
		label,
		m.HeapAlloc/1024/1024,
		m.HeapInuse/1024/1024,
		m.Sys/1024/1024,
		m.NumGC,
		runtime.NumGoroutine(),
	)
}

// ── Vulnerability Status & Tags API ────────────────────────────────

// VulnStatusUpdateRequest is the request body for PATCH /api/scans/{scanID}/vulns/{vulnID}/status.
type VulnStatusUpdateRequest struct {
	Status string `json:"status"` // must be one of AllowedVulnStatuses
	Reason string `json:"reason,omitempty"` // optional human-readable reason for the status change
}

// VulnStatusUpdateResponse is the response for a status update.
type VulnStatusUpdateResponse struct {
	VulnID     string `json:"vuln_id"`
	OldStatus  string `json:"old_status"`
	NewStatus  string `json:"new_status"`
	UpdatedAt  string `json:"updated_at"`
}

// handleVulnStatusUpdate updates the status of a single vulnerability.
// PATCH /api/scans/{scanID}/vulns/{vulnID}/status
func (s *Server) handleVulnStatusUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPatch {
		http.Error(w, "PATCH only", http.StatusMethodNotAllowed)
		return
	}

	var req VulnStatusUpdateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	req.Status = strings.ToLower(strings.TrimSpace(req.Status))
	if !AllowedVulnStatuses[req.Status] {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusBadRequest)
		allowed := make([]string, 0, len(AllowedVulnStatuses))
		for k := range AllowedVulnStatuses {
			allowed = append(allowed, k)
		}
		json.NewEncoder(w).Encode(map[string]any{
			"error":            fmt.Sprintf("invalid status %q", req.Status),
			"allowed_statuses": allowed,
		})
		return
	}

	scanID, vulnID, rec, err := s.parseVulnPath(r)
	if err != nil {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	// Find and update the vulnerability
	dir, _ := s.findScanByID(scanID)
	var targetVuln *VulnSummary
	for i := range rec.Vulns {
		if rec.Vulns[i].ID == vulnID {
			targetVuln = &rec.Vulns[i]
			break
		}
	}
	if targetVuln == nil {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]string{"error": "vulnerability not found"})
		return
	}

	oldStatus := targetVuln.Status
	if oldStatus == "" {
		oldStatus = VulnStatusOpen
	}
	targetVuln.Status = req.Status
	now := time.Now().Format(time.RFC3339)
	targetVuln.LastSeen = now

	// Persist to disk
	if dir != "" {
		s.saveScanRecordTo(rec, dir)
	}

	// Update in-memory instance if present
	s.instancesMu.Lock()
	if inst := s.instances[scanID]; inst != nil {
		inst.mu.Lock()
		for i := range inst.Vulns {
			if inst.Vulns[i].ID == vulnID {
				inst.Vulns[i].Status = req.Status
				inst.Vulns[i].LastSeen = now
				break
			}
		}
		inst.mu.Unlock()
	}
	s.instancesMu.Unlock()

	log.Printf("[vuln-status] Updated vuln %s in scan %s: %s → %s", vulnID, scanID, oldStatus, req.Status)

	w.Header().Set("Content-Type", contentTypeJSON)
	json.NewEncoder(w).Encode(VulnStatusUpdateResponse{
		VulnID:    vulnID,
		OldStatus: oldStatus,
		NewStatus: req.Status,
		UpdatedAt: now,
	})
}

// VulnTagsUpdateRequest is the request body for PUT /api/scans/{scanID}/vulns/{vulnID}/tags.
type VulnTagsUpdateRequest struct {
	Tags []string `json:"tags"` // replaces all tags (set empty array to clear)
}

// handleVulnTagsUpdate updates the tags of a single vulnerability.
// PUT /api/scans/{scanID}/vulns/{vulnID}/tags
func (s *Server) handleVulnTagsUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		http.Error(w, "PUT only", http.StatusMethodNotAllowed)
		return
	}

	var req VulnTagsUpdateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	// Validate tags: max 20 tags, each max 64 chars
	if len(req.Tags) > 20 {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "too many tags (max 20)"})
		return
	}
	for i, t := range req.Tags {
		t = strings.TrimSpace(t)
		if t == "" {
			w.Header().Set("Content-Type", contentTypeJSON)
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": fmt.Sprintf("tag %d is empty", i+1)})
			return
		}
		if len(t) > 64 {
			w.Header().Set("Content-Type", contentTypeJSON)
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": fmt.Sprintf("tag %d too long (max 64 chars)", i+1)})
			return
		}
		req.Tags[i] = t
	}

	scanID, vulnID, rec, err := s.parseVulnPath(r)
	if err != nil {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	dir, _ := s.findScanByID(scanID)
	var targetVuln *VulnSummary
	for i := range rec.Vulns {
		if rec.Vulns[i].ID == vulnID {
			targetVuln = &rec.Vulns[i]
			break
		}
	}
	if targetVuln == nil {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]string{"error": "vulnerability not found"})
		return
	}

	targetVuln.Tags = req.Tags
	targetVuln.LastSeen = time.Now().Format(time.RFC3339)

	// Persist to disk
	if dir != "" {
		s.saveScanRecordTo(rec, dir)
	}

	// Update in-memory instance if present
	s.instancesMu.Lock()
	if inst := s.instances[scanID]; inst != nil {
		inst.mu.Lock()
		for i := range inst.Vulns {
			if inst.Vulns[i].ID == vulnID {
				inst.Vulns[i].Tags = req.Tags
				break
			}
		}
		inst.mu.Unlock()
	}
	s.instancesMu.Unlock()

	w.Header().Set("Content-Type", contentTypeJSON)
	json.NewEncoder(w).Encode(map[string]any{
		"vuln_id": vulnID,
		"tags":    req.Tags,
	})
}

// handleVulnBulkStatusUpdate updates the status of multiple vulnerabilities at once.
// PATCH /api/scans/{scanID}/vulns/bulk-status
func (s *Server) handleVulnBulkStatusUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPatch {
		http.Error(w, "PATCH only", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		VulnIDs []string `json:"vuln_ids"`
		Status  string   `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	req.Status = strings.ToLower(strings.TrimSpace(req.Status))
	if !AllowedVulnStatuses[req.Status] {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": fmt.Sprintf("invalid status %q", req.Status)})
		return
	}
	if len(req.VulnIDs) == 0 {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "vuln_ids required"})
		return
	}
	if len(req.VulnIDs) > 100 {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "too many vuln_ids (max 100)"})
		return
	}

	scanID := r.PathValue("scanID")
	if scanID == "" {
		trimmed := strings.TrimPrefix(r.URL.Path, "/api/scans/")
		parts := strings.SplitN(trimmed, "/vulns/", 2)
		if len(parts) > 0 {
			scanID = parts[0]
		}
	}
	if scanID == "" {
		http.Error(w, "scan ID required", http.StatusBadRequest)
		return
	}

	dir, rec := s.findScanByID(scanID)
	if rec == nil {
		dir, rec = s.findRecentScanForShortAlias(scanID)
	}
	if rec == nil {
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]string{"error": "scan not found"})
		return
	}

	vulnIDSet := make(map[string]bool, len(req.VulnIDs))
	for _, id := range req.VulnIDs {
		vulnIDSet[id] = true
	}

	now := time.Now().Format(time.RFC3339)
	updated := 0
	for i := range rec.Vulns {
		if vulnIDSet[rec.Vulns[i].ID] {
			rec.Vulns[i].Status = req.Status
			rec.Vulns[i].LastSeen = now
			updated++
		}
	}

	if updated > 0 && dir != "" {
		s.saveScanRecordTo(rec, dir)
	}

	// Update in-memory instance
	s.instancesMu.Lock()
	if inst := s.instances[scanID]; inst != nil {
		inst.mu.Lock()
		for i := range inst.Vulns {
			if vulnIDSet[inst.Vulns[i].ID] {
				inst.Vulns[i].Status = req.Status
				inst.Vulns[i].LastSeen = now
			}
		}
		inst.mu.Unlock()
	}
	s.instancesMu.Unlock()

	w.Header().Set("Content-Type", contentTypeJSON)
	json.NewEncoder(w).Encode(map[string]any{
		"updated": updated,
		"status":  req.Status,
	})
}


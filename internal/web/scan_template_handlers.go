package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// ── GET /api/templates ── List all scan templates ────────────────────
func (s *Server) handleListTemplates(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	list := s.listTemplates()
	writeJSONStatus(w, http.StatusOK, list)
}

// validateTemplateFields validates common template fields.
// Returns an error message string; empty means valid.
func validateTemplateFields(t *ScanTemplate) string {
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" {
		return "template name is required"
	}
	if len(t.Name) > 200 {
		return "template name too long (max 200 chars)"
	}
	if t.ScanMode != "" && !allowedScanModes[t.ScanMode] {
		return fmt.Sprintf("invalid scan_mode: %q", t.ScanMode)
	}
	if t.ReconMode != "" && !allowedReconModes[strings.ToLower(t.ReconMode)] {
		return fmt.Sprintf("invalid recon_mode: %q", t.ReconMode)
	}
	if t.ScanIntensity != "" && !allowedScanIntensities[strings.ToLower(t.ScanIntensity)] {
		return fmt.Sprintf("invalid scan_intensity: %q", t.ScanIntensity)
	}
	if msg := validateSeverityFilter(t.SeverityFilter); msg != "" {
		return msg
	}
	if msg := validateTemplatePhases(t.Phases); msg != "" {
		return msg
	}
	return ""
}

// validateTemplatePhase checks phases are in [1,22].
func validateTemplatePhase(phases []int) string {
	for _, p := range phases {
		if p < 1 || p > 22 {
			return fmt.Sprintf("phase %d out of range [1, 22]", p)
		}
	}
	return ""
}

// validateTemplatePhases is an alias for consistency.
func validateTemplatePhases(phases []int) string { return validateTemplatePhase(phases) }

// ── POST /api/templates ── Create a new scan template ────────────────
func (s *Server) handleCreateTemplate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var t ScanTemplate
	if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	if msg := validateTemplateFields(&t); msg != "" {
		http.Error(w, msg, http.StatusBadRequest)
		return
	}

	// Don't allow caller to set ID
	t.ID = ""

	created := s.createTemplate(t)
	created.APIKey = maskAPIKey(created.APIKey)
	writeJSONStatus(w, http.StatusOK, created)
}

// ── GET /api/templates/{templateID} ── Get single template ───────────
func (s *Server) handleTemplateDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("templateID")
	if id == "" {
		http.Error(w, "missing template ID", http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodGet:
		t, ok := s.getTemplate(id)
		if !ok {
			http.Error(w, "template not found", http.StatusNotFound)
			return
		}
		writeJSONStatus(w, http.StatusOK, t)

	case http.MethodPut:
		var t ScanTemplate
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if msg := validateTemplateFields(&t); msg != "" {
			http.Error(w, msg, http.StatusBadRequest)
			return
		}

		updated, err := s.updateTemplate(id, t)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		updated.APIKey = maskAPIKey(updated.APIKey)
		writeJSONStatus(w, http.StatusOK, updated)

	case http.MethodDelete:
		if err := s.deleteTemplate(id); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// applyTemplateToRequest overlays a template's non-zero fields onto a ScanRequest.
// Fields that the user explicitly provides in the request body take precedence;
// template values fill in only the blanks.
func applyTemplateToRequest(req *ScanRequest, tpl ScanTemplate) {
	if req.Instruction == "" {
		req.Instruction = tpl.Instruction
	}
	if req.ScanMode == "" {
		req.ScanMode = tpl.ScanMode
	}
	if req.Model == "" {
		req.Model = tpl.Model
	}
	if req.APIKey == "" && tpl.APIKey != "" {
		req.APIKey = tpl.APIKey
	}
	if req.APIBase == "" {
		req.APIBase = tpl.APIBase
	}
	if req.DiscordWebhook == "" {
		req.DiscordWebhook = tpl.DiscordWebhook
	}
	if len(req.SeverityFilter) == 0 && len(tpl.SeverityFilter) > 0 {
		req.SeverityFilter = tpl.SeverityFilter
	}
	if len(req.Phases) == 0 && len(tpl.Phases) > 0 {
		req.Phases = tpl.Phases
	}
	if req.ReconMode == "" {
		req.ReconMode = tpl.ReconMode
	}
	if req.ScanIntensity == "" {
		req.ScanIntensity = tpl.ScanIntensity
	}
	if req.CompanyName == "" {
		req.CompanyName = tpl.CompanyName
	}
	if req.LogoPath == "" {
		req.LogoPath = tpl.LogoPath
	}
	if req.ProviderProfile == "" {
		req.ProviderProfile = tpl.ProviderProfile
	}
}

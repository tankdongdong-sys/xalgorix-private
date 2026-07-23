package web

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ScanTemplate is a reusable scan configuration that can be saved and later
// applied when starting a new scan. It captures every tunable field from
// ScanRequest except targets (which are supplied at invocation time).
type ScanTemplate struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Description    string   `json:"description,omitempty"`
	CreatedAt      string   `json:"created_at"`
	UpdatedAt      string   `json:"updated_at,omitempty"`

	// ── Scan configuration (mirrors ScanRequest) ──────────────────
	Instruction      string   `json:"instruction,omitempty"`
	ScanMode         string   `json:"scan_mode,omitempty"`
	Model            string   `json:"model,omitempty"`
	APIKey           string   `json:"api_key,omitempty"` // stored masked on read
	APIBase          string   `json:"api_base,omitempty"`
	DiscordWebhook   string   `json:"discord_webhook,omitempty"`
	SeverityFilter   []string `json:"severity_filter,omitempty"`
	Phases           []int    `json:"phases,omitempty"`
	ReconMode        string   `json:"recon_mode,omitempty"`
	ScanIntensity    string   `json:"scan_intensity,omitempty"`
	CompanyName      string   `json:"company_name,omitempty"`
	LogoPath         string   `json:"logo_path,omitempty"`
	ProviderProfile  string   `json:"provider_profile,omitempty"`
}

// templateDir returns the directory where scan templates are persisted.
func (s *Server) templateDir() string {
	return filepath.Join(s.dataDir, "_templates")
}

// loadTemplatesFromDisk reads all template JSON files from disk.
func (s *Server) loadTemplatesFromDisk() {
	dir := s.templateDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		log.Printf("[TEMPLATES] Error reading templates dir: %v", err)
		return
	}
	count := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			log.Printf("[TEMPLATES] Error reading %s: %v", e.Name(), err)
			continue
		}
		var t ScanTemplate
		if err := json.Unmarshal(data, &t); err != nil {
			log.Printf("[TEMPLATES] Error parsing %s: %v", e.Name(), err)
			continue
		}
		s.templatesMu.Lock()
		s.templates[t.ID] = t
		s.templatesMu.Unlock()
		count++
	}
	if count > 0 {
		log.Printf("[TEMPLATES] Loaded %d scan template(s) from %s", count, dir)
	}
}

// saveTemplateToDisk persists a single template to disk.
func saveTemplateToDisk(dir string, t ScanTemplate) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("create templates dir: %w", err)
	}
	data, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal template: %w", err)
	}
	path := filepath.Join(dir, t.ID+".json")
	return os.WriteFile(path, data, 0644)
}

// deleteTemplateFromDisk removes a template file from disk.
func deleteTemplateFromDisk(dir, id string) error {
	path := filepath.Join(dir, id+".json")
	err := os.Remove(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// maskAPIKey returns a masked version of the API key for display.
// Keys shorter than 8 chars are fully masked.
func maskAPIKey(key string) string {
	if key == "" {
		return ""
	}
	if len(key) <= 8 {
		return "****"
	}
	return key[:4] + strings.Repeat("*", len(key)-8) + key[len(key)-4:]
}

// ── CRUD helpers ────────────────────────────────────────────────────

func (s *Server) listTemplates() []ScanTemplate {
	s.templatesMu.RLock()
	defer s.templatesMu.RUnlock()
	out := make([]ScanTemplate, 0, len(s.templates))
	for _, t := range s.templates {
		// Return masked API key
		cp := t
		cp.APIKey = maskAPIKey(t.APIKey)
		out = append(out, cp)
	}
	return out
}

func (s *Server) getTemplate(id string) (ScanTemplate, bool) {
	s.templatesMu.RLock()
	t, ok := s.templates[id]
	s.templatesMu.RUnlock()
	if ok {
		t.APIKey = maskAPIKey(t.APIKey)
	}
	return t, ok
}

func (s *Server) createTemplate(t ScanTemplate) ScanTemplate {
	if t.ID == "" {
		t.ID = randomSlug()
	}
	now := time.Now().Format(time.RFC3339)
	t.CreatedAt = now
	t.UpdatedAt = now

	s.templatesMu.Lock()
	s.templates[t.ID] = t
	s.templatesMu.Unlock()

	_ = saveTemplateToDisk(s.templateDir(), t)
	return t
}

func (s *Server) updateTemplate(id string, t ScanTemplate) (ScanTemplate, error) {
	s.templatesMu.Lock()
	existing, ok := s.templates[id]
	if !ok {
		s.templatesMu.Unlock()
		return ScanTemplate{}, fmt.Errorf("template %s not found", id)
	}
	t.ID = id
	t.CreatedAt = existing.CreatedAt
	t.UpdatedAt = time.Now().Format(time.RFC3339)
	s.templates[id] = t
	s.templatesMu.Unlock()

	_ = saveTemplateToDisk(s.templateDir(), t)
	return t, nil
}

func (s *Server) deleteTemplate(id string) error {
	s.templatesMu.Lock()
	_, ok := s.templates[id]
	if !ok {
		s.templatesMu.Unlock()
		return fmt.Errorf("template %s not found", id)
	}
	delete(s.templates, id)
	s.templatesMu.Unlock()

	return deleteTemplateFromDisk(s.templateDir(), id)
}

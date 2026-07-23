// Package web provides the Xalgorix web UI server.
package web

import (
	"bufio"
	cryptorand "crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
)

// makeScanDir creates a per-target scan directory with nested structure: target/date/randomslug
func (s *Server) makeScanDir(target string) string {
	dateDir := time.Now().Format("2006-01-02")
	scanDirName := fmt.Sprintf("%s_%s", sanitizeTarget(target), randomSlug())
	scanDir := filepath.Join(s.dataDir, target, dateDir, scanDirName)
	if err := os.MkdirAll(scanDir, 0755); err != nil {
		log.Printf("[ERROR] Failed to create scan directory %s: %v", scanDir, err)
	}
	return scanDir
}

func (s *Server) scanDirForResume(req ScanRequest, target string) (string, bool) {
	if !req.IsResume || req.ResumeScanDir == "" {
		return s.makeScanDir(target), false
	}
	if req.ResumeActiveTarget != "" && req.ResumeActiveTarget != target {
		return s.makeScanDir(target), false
	}
	return s.resumeScanDirOrNew(req.ResumeScanDir, target)
}

func (s *Server) scanDirForWildcardSubdomainResume(req ScanRequest, subdomain string, subIndex int) (string, bool) {
	if !req.IsResume || req.ResumeSubScanDir == "" {
		return s.makeScanDir(subdomain), false
	}
	if req.ResumeSubIndex != subIndex {
		return s.makeScanDir(subdomain), false
	}
	if req.ResumeSubScanTarget != "" && req.ResumeSubScanTarget != subdomain {
		return s.makeScanDir(subdomain), false
	}
	return s.resumeScanDirOrNew(req.ResumeSubScanDir, subdomain)
}

func (s *Server) resumeScanDirOrNew(scanDir, target string) (string, bool) {
	cleanDir := filepath.Clean(scanDir)
	dataDir := filepath.Clean(s.dataDir)
	rel, err := filepath.Rel(dataDir, cleanDir)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		log.Printf("[AUTO-RESUME] Ignoring unsafe resume scan dir %q", scanDir)
		return s.makeScanDir(target), false
	}
	if err := os.MkdirAll(cleanDir, 0755); err != nil {
		log.Printf("[AUTO-RESUME] Failed to reuse scan dir %s: %v", cleanDir, err)
		return s.makeScanDir(target), false
	}
	return cleanDir, true
}

func loadScanRecordFromDir(scanDir string) (*ScanRecord, bool) {
	if scanDir == "" {
		return nil, false
	}
	data, err := os.ReadFile(filepath.Join(scanDir, "scan.json"))
	if err != nil {
		return nil, false
	}
	var rec ScanRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, false
	}
	return &rec, true
}

func subdomainTargetsFromRecord(rec *ScanRecord) []string {
	if rec == nil {
		return nil
	}
	seen := make(map[string]bool)
	targets := make([]string, 0, len(rec.SubScans))
	for _, child := range rec.SubScans {
		target := strings.TrimSpace(child.Target)
		if target == "" || seen[target] {
			continue
		}
		seen[target] = true
		targets = append(targets, target)
	}
	return targets
}

// runSingleTarget handles a single-site mode scan for one target.
// handleUploadTargets parses a text file with one target per line.
func (s *Server) handleUploadTargets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}

	if err := r.ParseMultipartForm(uploadMaxTargetsBytes); err != nil {
		http.Error(w, "failed to parse multipart form: "+err.Error(), http.StatusBadRequest)
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "file required", http.StatusBadRequest)
		return
	}
	defer file.Close()

	var targets []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			targets = append(targets, line)
		}
	}
	if err := scanner.Err(); err != nil {
		log.Printf("[ERROR] Failed to read uploaded targets file: %v", err)
	}

	w.Header().Set("Content-Type", contentTypeJSON)
	json.NewEncoder(w).Encode(map[string]any{
		"targets": targets,
		"count":   len(targets),
	})
}

// handleUploadInstructions reads a text file and returns its content.
func (s *Server) handleUploadInstructions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}

	if err := r.ParseMultipartForm(uploadMaxInstructionsBytes); err != nil {
		http.Error(w, "failed to parse multipart form: "+err.Error(), http.StatusBadRequest)
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "file required", http.StatusBadRequest)
		return
	}
	defer file.Close()

	data, err := io.ReadAll(file)
	if err != nil {
		http.Error(w, "read error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", contentTypeJSON)
	json.NewEncoder(w).Encode(map[string]string{
		"content": string(data),
	})
}

// handleUploadLogo accepts an image file upload and saves it to the logos directory.
func (s *Server) handleUploadLogo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}

	if err := r.ParseMultipartForm(uploadMaxLogoBytes); err != nil { // 5MB max
		http.Error(w, "failed to parse multipart form: "+err.Error(), http.StatusBadRequest)
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "file required", http.StatusBadRequest)
		return
	}
	defer file.Close()

	// Validate file extension. PDF reports can embed PNG/JPEG reliably; keep
	// uploads constrained to formats the report renderer can use.
	originalName := filepath.Base(header.Filename)
	ext := strings.ToLower(filepath.Ext(originalName))
	allowedExts := map[string]bool{".png": true, ".jpg": true, ".jpeg": true}
	if !allowedExts[ext] {
		http.Error(w, "unsupported image format: "+ext+" (allowed: png, jpg, jpeg)", http.StatusBadRequest)
		return
	}

	// Create logos directory
	logosDir := filepath.Join(s.dataDir, "logos")
	if err := os.MkdirAll(logosDir, 0755); err != nil {
		log.Printf("[ERROR] Failed to create logos directory: %v", err)
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}

	// Generate unique filename: timestamp_sanitizedname.ext
	nameOnly := strings.TrimSuffix(originalName, filepath.Ext(originalName))
	safeName := regexp.MustCompile(`[^a-zA-Z0-9._-]+`).ReplaceAllString(nameOnly, "_")
	safeName = strings.Trim(safeName, "._-")
	if safeName == "" {
		safeName = "logo"
	}
	fileName := fmt.Sprintf("%d_%s%s", time.Now().UnixMilli(), safeName, ext)
	dstPath := filepath.Join(logosDir, fileName)

	dst, err := os.Create(dstPath)
	if err != nil {
		log.Printf("[ERROR] Failed to create logo file: %v", err)
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	defer dst.Close()

	if _, err := io.Copy(dst, file); err != nil {
		log.Printf("[ERROR] Failed to write logo file: %v", err)
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}

	// Return the serving path
	servingPath := "/uploads/logos/" + fileName
	log.Printf("Logo uploaded: %s → %s", header.Filename, servingPath)

	w.Header().Set("Content-Type", contentTypeJSON)
	json.NewEncoder(w).Encode(map[string]string{
		"path":     servingPath,
		"filename": originalName,
	})
}

// randomSlug generates a short random hex string for scan IDs.
func randomSlug() string {
	b := make([]byte, 4)
	if _, err := cryptorand.Read(b); err != nil {
		log.Printf("Warning: crypto/rand failed, falling back to time-based slug: %v", err)
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return fmt.Sprintf("%x", b)
}

// sanitizeTarget creates a safe directory name from a target URL/domain.
func sanitizeTarget(target string) string {
	re := regexp.MustCompile(`[^a-zA-Z0-9._-]`)
	clean := re.ReplaceAllString(target, "_")
	clean = strings.TrimPrefix(clean, "https___")
	clean = strings.TrimPrefix(clean, "http___")
	clean = strings.Trim(clean, "_")
	if len(clean) > 60 {
		clean = clean[:60]
	}
	return clean
}

// importLegacyDataDir copies scan records from the pre-migration data
// directory ~/xalgorix-data/ into the active s.dataDir, idempotently
// and non-destructively. Each scan ID already present under dataDir is
// skipped. On completion (or no-op early return), a sentinel file
// .legacy-imported is written so subsequent starts skip the walk.
//
// Returns the number of scans imported.
//
// Validates: Property 6 (legacy-import idempotence) of the
// findings-consistency-and-pagination spec.
func (s *Server) importLegacyDataDir() (int, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return 0, fmt.Errorf("home dir: %w", err)
	}
	legacyPath := filepath.Join(home, "xalgorix-data")
	sentinelPath := filepath.Join(s.dataDir, ".legacy-imported")

	// Early return: legacy IS the active dir — nothing to migrate.
	if filepath.Clean(legacyPath) == filepath.Clean(s.dataDir) {
		return 0, nil
	}
	// Early return: already imported once.
	if _, err := os.Stat(sentinelPath); err == nil {
		return 0, nil
	}
	// Early return: legacy dir doesn't exist or is empty.
	if info, err := os.Stat(legacyPath); err != nil || !info.IsDir() {
		// Still write the sentinel to skip future stat() calls.
		if err := os.MkdirAll(s.dataDir, 0o700); err != nil {
			log.Printf("[legacy-import] failed to create data dir %s: %v", s.dataDir, err)
		}
		if err := os.WriteFile(sentinelPath, []byte("nothing-to-import\n"), 0o600); err != nil {
			log.Printf("[legacy-import] failed to write sentinel %s: %v", sentinelPath, err)
		}
		return 0, nil
	}

	existing := map[string]bool{}
	for _, entry := range s.findAllScans() {
		if entry.rec.ID != "" {
			existing[entry.rec.ID] = true
		}
	}

	imported := 0
	skipped := 0
	walkErr := filepath.WalkDir(legacyPath, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			log.Printf("[legacy-import] walk %s: %v", path, err)
			skipped++
			return nil // best effort; skip unreadable entries
		}
		if d.IsDir() || d.Name() != "scan.json" {
			return nil
		}
		// Read the scan.json to extract the id and target.
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			log.Printf("[legacy-import] skipped %s: read error: %v", path, readErr)
			skipped++
			return nil
		}
		var rec ScanRecord
		if jerr := json.Unmarshal(data, &rec); jerr != nil {
			log.Printf("[legacy-import] skipped %s: malformed json: %v", path, jerr)
			skipped++
			return nil
		}
		if rec.ID == "" {
			log.Printf("[legacy-import] skipped %s: missing scan id", path)
			skipped++
			return nil
		}
		if existing[rec.ID] {
			// Already present in active dataDir — not an error, no log spam.
			return nil
		}

		// Determine destination directory using the same date-stamped
		// shape as createScanDirFor: dataDir/<target>/<date>/<scan-id>/
		srcDir := filepath.Dir(path)
		target := sanitizeTarget(rec.Target)
		if target == "" {
			target = "unknown"
		}
		date := ""
		if t, perr := time.Parse(time.RFC3339, rec.StartedAt); perr == nil {
			date = t.Format("2006-01-02")
		} else if t, perr := time.Parse(time.RFC3339Nano, rec.StartedAt); perr == nil {
			date = t.Format("2006-01-02")
		} else {
			date = time.Now().Format("2006-01-02")
		}
		dstDir := filepath.Join(s.dataDir, target, date, rec.ID)

		if err := copyDirRecursive(srcDir, dstDir); err != nil {
			log.Printf("[legacy-import] copy %s -> %s: %v", srcDir, dstDir, err)
			skipped++
			return nil
		}
		imported++
		existing[rec.ID] = true
		return nil
	})
	if walkErr != nil {
		return imported, walkErr
	}

	// Write sentinel even on partial success — failed copies are logged
	// and the user can retry by removing the sentinel.
	if err := os.MkdirAll(s.dataDir, 0o700); err != nil {
		log.Printf("[legacy-import] mkdir dataDir: %v", err)
	}
	if err := os.WriteFile(sentinelPath, []byte(fmt.Sprintf("imported=%d skipped=%d at=%s\n", imported, skipped, time.Now().Format(time.RFC3339))), 0o600); err != nil {
		log.Printf("[legacy-import] write sentinel: %v", err)
	}
	if skipped > 0 {
		log.Printf("[legacy-import] imported %d scans, skipped %d (see log lines above) from %s", imported, skipped, legacyPath)
	} else {
		log.Printf("[legacy-import] imported %d scans from %s", imported, legacyPath)
	}
	return imported, nil
}

// copyDirRecursive copies src directory tree to dst, creating dst if
// needed. Existing files at dst are overwritten. Used by
// importLegacyDataDir for non-destructive copy semantics (legacy dir
// preserved untouched).
func copyDirRecursive(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		defer out.Close()
		_, err = io.Copy(out, in)
		return err
	})
}

// saveScanRecordTo saves a scan record to a specific directory.
func (s *Server) saveScanRecordTo(rec *ScanRecord, scanDir string) {
	if scanDir == "" {
		return
	}

	// Check disk space before writing (50MB minimum)
	if avail := diskAvailable(scanDir); avail > 0 && avail < 50*1024*1024 {
		log.Printf("Warning: low disk space (%d MB available), scan record may fail to save", avail/1024/1024)
		s.broadcast(WSEvent{Type: "error", Content: fmt.Sprintf("⚠️ Low disk space: %d MB remaining. Scan data may not be saved.", avail/1024/1024)})
	}

	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		log.Printf("Error: failed to marshal scan record: %v", err)
		return
	}
	if err := os.WriteFile(filepath.Join(scanDir, "scan.json"), data, 0644); err != nil {
		log.Printf("Error: failed to save scan record to %s: %v", scanDir, err)
		s.broadcast(WSEvent{Type: "error", Content: fmt.Sprintf("⚠️ Failed to save scan data: %v", err)})
		return
	}
	// Invalidate scan index cache so the next findAllScans sees the updated record.
	s.invalidateScanCache()
}

// diskAvailable returns available bytes on the filesystem containing path, or 0 on error.
func diskAvailable(path string) uint64 {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0
	}
	return stat.Bavail * uint64(stat.Bsize)
}

// vulnToSummary converts a reporting.Vulnerability to a VulnSummary with all fields.
func vulnToSummary(v reporting.Vulnerability) VulnSummary {
	return VulnSummary{
		ID:                 v.ID,
		Title:              v.Title,
		Severity:           v.Severity,
		Target:             v.Target,
		Endpoint:           v.Endpoint,
		CVSS:               v.CVSS,
		CVSSVector:         v.CVSSVector,
		Description:        v.Description,
		Impact:             v.Impact,
		Method:             v.Method,
		CVE:                v.CVE,
		CWE:                v.CWE,
		OWASP:              v.OWASP,
		TechnicalAnalysis:  v.TechnicalAnalysis,
		PoCDescription:     v.PoCDescription,
		PoCScript:          v.PoCScript,
		HttpPoC:            v.HttpPoC,
		Remediation:        v.Remediation,
		ExploitationProof:  v.ExploitationProof,
		VerificationMethod: v.VerificationMethod,
	}
}

func metadataString(metadata map[string]any, key string) (string, bool) {
	if metadata == nil {
		return "", false
	}
	value, ok := metadata[key]
	if !ok {
		return "", false
	}
	text, ok := value.(string)
	if !ok {
		return "", false
	}
	text = strings.TrimSpace(text)
	return text, text != ""
}

func findReportedVulnerabilityByID(vulns []reporting.Vulnerability, id string) (reporting.Vulnerability, bool) {
	for _, vuln := range vulns {
		if vuln.ID == id {
			return vuln, true
		}
	}
	return reporting.Vulnerability{}, false
}

func appendVulnSummaryUnique(vulns *[]VulnSummary, vuln VulnSummary) bool {
	key := vulnSummaryKey(vuln)
	for i := range *vulns {
		if vulnSummaryKey((*vulns)[i]) == key {
			// Duplicate found: merge metadata rather than silently dropping.
			// Preserve the first-seen timestamp; update last-seen and bump count.
			mergeVulnSummary(&(*vulns)[i], vuln)
			return false
		}
	}
	// New vulnerability: set FirstSeen/LastSeen if not already set
	if vuln.FirstSeen == "" {
		vuln.FirstSeen = time.Now().Format(time.RFC3339)
	}
	if vuln.LastSeen == "" {
		vuln.LastSeen = vuln.FirstSeen
	}
	if vuln.Status == "" {
		vuln.Status = VulnStatusOpen
	}
	*vulns = append(*vulns, vuln)
	return true
}

// mergeVulnSummary updates an existing vulnerability with richer info from a
// duplicate report. It keeps the earliest FirstSeen, updates LastSeen to now,
// increments DuplicateCount, and fills in any previously empty fields.
func mergeVulnSummary(existing *VulnSummary, incoming VulnSummary) {
	now := time.Now().Format(time.RFC3339)
	existing.DuplicateCount++
	existing.LastSeen = now

	// Fill empty fields from incoming report
	if incoming.Description != "" && existing.Description == "" {
		existing.Description = incoming.Description
	}
	if incoming.Impact != "" && existing.Impact == "" {
		existing.Impact = incoming.Impact
	}
	if incoming.Remediation != "" && existing.Remediation == "" {
		existing.Remediation = incoming.Remediation
	}
	if incoming.TechnicalAnalysis != "" && existing.TechnicalAnalysis == "" {
		existing.TechnicalAnalysis = incoming.TechnicalAnalysis
	}
	if incoming.PoCDescription != "" && existing.PoCDescription == "" {
		existing.PoCDescription = incoming.PoCDescription
	}
	if incoming.PoCScript != "" && existing.PoCScript == "" {
		existing.PoCScript = incoming.PoCScript
	}
	if incoming.HttpPoC != "" && existing.HttpPoC == "" {
		existing.HttpPoC = incoming.HttpPoC
	}
	if incoming.ExploitationProof != "" && existing.ExploitationProof == "" {
		existing.ExploitationProof = incoming.ExploitationProof
	}
	if incoming.VerificationMethod != "" && existing.VerificationMethod == "" {
		existing.VerificationMethod = incoming.VerificationMethod
	}
	if incoming.CVSS > existing.CVSS {
		existing.CVSS = incoming.CVSS
	}
	if incoming.CVSSVector != "" && existing.CVSSVector == "" {
		existing.CVSSVector = incoming.CVSSVector
	}
	if incoming.CVE != "" && existing.CVE == "" {
		existing.CVE = incoming.CVE
	}
	if incoming.CWE != "" && existing.CWE == "" {
		existing.CWE = incoming.CWE
	}
	if incoming.OWASP != "" && existing.OWASP == "" {
		existing.OWASP = incoming.OWASP
	}
	if incoming.OWASPCategory != "" && existing.OWASPCategory == "" {
		existing.OWASPCategory = incoming.OWASPCategory
	}
	// Merge tags (union, no duplicates)
	if len(incoming.Tags) > 0 {
		tagSet := make(map[string]bool, len(existing.Tags))
		for _, t := range existing.Tags {
			tagSet[t] = true
		}
		for _, t := range incoming.Tags {
			if !tagSet[t] {
				existing.Tags = append(existing.Tags, t)
				tagSet[t] = true
			}
		}
	}
}

func vulnSummaryKey(v VulnSummary) string {
	return strings.Join([]string{
		normalizeSummaryPart(v.Title),
		normalizeSummaryPart(v.Target),
		normalizeSummaryPart(v.Endpoint),
		normalizeSummaryPart(v.Method),
		normalizeSummaryPart(v.CVE),
		normalizeSummaryPart(v.CWE),
		normalizeSummaryPart(v.Severity),
	}, "|")
}

func normalizeSummaryPart(value string) string {
	return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(value))), " ")
}

// generateReportAt generates a PDF report, saving it to a specific directory.
func (s *Server) generateReportAt(scan *ScanRecord, scanDir string) (string, error) {
	// Temporarily set currentScanDir for the report generator,
	// then restore it. The report.go generateReport method reads s.currentScanDir.
	s.mu.Lock()
	prevDir := s.currentScanDir
	s.currentScanDir = scanDir
	s.mu.Unlock()

	reportPath, err := s.generateReport(scan)

	s.mu.Lock()
	s.currentScanDir = prevDir
	s.mu.Unlock()

	return reportPath, err
}

// scanEntry holds a discovered scan.json path and its parsed record.
type scanEntry struct {
	dir string     // directory containing scan.json
	rec ScanRecord // parsed record
}

// findAllScans returns all scan entries, using the in-memory cache
// when fresh and falling back to a disk walk on cache miss or expiry.
// Structure: dataDir/target/date/slug/scan.json
func (s *Server) findAllScans() []scanEntry {
	return s.findAllScansCached()
}

// findScanByID searches for a scan by its AgentID (the slug dir name).
func (s *Server) findScanByID(scanID string) (string, *ScanRecord) {
	// Sanitize: prevent path traversal via ../
	scanID = filepath.Base(scanID)
	if scanID == "" || scanID == "." || scanID == ".." {
		return "", nil
	}

	// First: prefer top-level scans. Multiple wildcard child records share the
	// same instance id; returning a child here makes the UI route land on one
	// subdomain instead of the parent wildcard scan.
	entries := s.findAllScans()
	for _, entry := range entries {
		if entry.rec.ParentTarget != "" {
			continue
		}
		if entry.rec.ID == scanID || entry.rec.InstanceID == scanID || filepath.Base(entry.dir) == scanID {
			return entry.dir, &entry.rec
		}
	}
	// Second: allow direct child lookup when the caller explicitly uses a child
	// scan id, for report generation and historical compatibility.
	for _, entry := range entries {
		if entry.rec.ID == scanID || entry.rec.InstanceID == scanID || filepath.Base(entry.dir) == scanID {
			return entry.dir, &entry.rec
		}
	}
	// Second: try legacy flat path as fallback (dataDir/scanID/scan.json)
	direct := filepath.Join(s.dataDir, scanID, "scan.json")
	if data, err := os.ReadFile(direct); err == nil {
		var rec ScanRecord
		if json.Unmarshal(data, &rec) == nil {
			return filepath.Join(s.dataDir, scanID), &rec
		}
	}
	return "", nil
}

var shortHexIDPattern = regexp.MustCompile(`^[a-f0-9]{8}$`)

func (s *Server) findRecentScanForShortAlias(scanID string) (string, *ScanRecord) {
	if !shortHexIDPattern.MatchString(scanID) {
		return "", nil
	}

	entries := s.findAllScans()
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].rec.StartedAt > entries[j].rec.StartedAt
	})

	for _, entry := range entries {
		if entry.rec.ParentTarget != "" {
			continue
		}
		startedAt, err := time.Parse(time.RFC3339Nano, entry.rec.StartedAt)
		if err != nil {
			continue
		}
		if time.Since(startedAt) > recentScanStaleness {
			continue
		}
		log.Printf("[web] Resolving short scan route %s to recent scan %s", scanID, entry.rec.ID)
		return entry.dir, &entry.rec
	}
	return "", nil
}


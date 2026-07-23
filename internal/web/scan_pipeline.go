// Package web provides the Xalgorix web UI server.
package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"github.com/xalgord/xalgorix/v4/internal/agent"
	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/llm"
	"github.com/xalgord/xalgorix/v4/internal/resources"
	"github.com/xalgord/xalgorix/v4/internal/safe"
	"github.com/xalgord/xalgorix/v4/internal/sandbox"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"github.com/xalgord/xalgorix/v4/internal/tools/agentsgraph"
	"github.com/xalgord/xalgorix/v4/internal/tools/browser"
	"github.com/xalgord/xalgorix/v4/internal/tools/notes"
	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
	"github.com/xalgord/xalgorix/v4/internal/tools/terminal"
)

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}

	var req ScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	// Apply scan template if template_id is specified.
	// Template defaults fill in blanks; explicit request fields take precedence.
	if req.TemplateID != "" {
		s.templatesMu.RLock()
		realTpl, ok := s.templates[req.TemplateID]
		s.templatesMu.RUnlock()
		if !ok {
			http.Error(w, fmt.Sprintf("template %q not found", req.TemplateID), http.StatusBadRequest)
			return
		}
		applyTemplateToRequest(&req, realTpl)
	}

	if len(req.Targets) == 0 {
		http.Error(w, "targets required", http.StatusBadRequest)
		return
	}
	if msg := validateTargets(req.Targets, maxTargetsPerScan); msg != "" {
		validationError(w, msg)
		return
	}
	if req.Name != "" && len(req.Name) > maxScanNameLen {
		validationError(w, fmt.Sprintf("scan name too long (max %d chars)", maxScanNameLen))
		return
	}
	if req.Instruction != "" && len(req.Instruction) > maxInstructionLen {
		validationError(w, fmt.Sprintf("instruction too long (max %d chars)", maxInstructionLen))
		return
	}
	if req.ScanMode != "" && !allowedScanModes[req.ScanMode] {
		validationError(w, fmt.Sprintf("invalid scan_mode %q (allowed: single, wildcard, dast)", req.ScanMode))
		return
	}
	if req.ReconMode != "" && !allowedReconModes[strings.ToLower(req.ReconMode)] {
		validationError(w, fmt.Sprintf("invalid recon_mode %q (allowed: active, passive)", req.ReconMode))
		return
	}
	if req.ScanIntensity != "" && !allowedScanIntensities[strings.ToLower(req.ScanIntensity)] {
		validationError(w, fmt.Sprintf("invalid scan_intensity %q (allowed: active, passive)", req.ScanIntensity))
		return
	}
	if len(req.SeverityFilter) > 0 {
		if msg := validateSeverityFilter(req.SeverityFilter); msg != "" {
			validationError(w, msg)
			return
		}
	}
	if msg := validateDiscordWebhook(req.DiscordWebhook); msg != "" {
		validationError(w, msg)
		return
	}
	normalizeScanRequestActivity(&req)

	// R11.6 precondition check: if the request names a
	// provider_profile, fail fast with HTTP 400 BEFORE spawning a
	// scan goroutine. Other resolver errors are intentionally NOT
	// surfaced here — they're either transient (file lock contention
	// during a concurrent profile edit) or downstream concerns the
	// LLM client's own resolver will report when it actually runs
	// the request. This guard exists solely so a misspelled profile
	// id never produces a "started" instance the operator then has
	// to clean up.
	if _, err := s.resolveScanCredentials(r.Context(), req, s.cfg); err != nil {
		if errors.Is(err, errUnknownProviderProfile) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// Non-sentinel resolver error (typically a transient
		// flock contention or a profile race-deleted between
		// the dashboard's profile-list fetch and the scan
		// submission). M8: log so the error is visible at
		// triage time rather than being silently swallowed; the
		// LLM client's own resolver will surface a follow-up
		// envelope at first chat call.
		log.Printf("scan: precondition resolveScanCredentials returned non-sentinel error: %v", err)
		// fall through — surface the error only when it is the
		// canonical R11.6 sentinel.
	}

	// Apply LLM provider settings from web UI securely using a copy
	scanCfg := *s.cfg // shallow copy
	if req.Model != "" {
		scanCfg.LLM = req.Model
	}
	if req.APIKey != "" {
		scanCfg.APIKey = req.APIKey
	}
	if req.APIBase != "" {
		scanCfg.APIBase = req.APIBase
	}

	// Save-only mode: create a persistent scan config without starting execution
	if req.SaveOnly {
		instanceID := randomSlug()
		now := time.Now().Format(time.RFC3339Nano)
		inst := &ScanInstance{
			ID:             instanceID,
			Name:           req.Name,
			Targets:        strings.Join(req.Targets, ", "),
			Status:         "saved",
			StartedAt:      now,
			ScanMode:       req.ScanMode,
			Instruction:    req.Instruction,
			SeverityFilter: req.SeverityFilter,
			Phases:         req.Phases,
			ReconMode:      req.ReconMode,
			ScanIntensity:  req.ScanIntensity,
			CurrentPhase:   firstSelectedPhase(req.Phases),
			CompanyName:    req.CompanyName,
			LogoPath:       req.LogoPath,
			DiscordWebhook: req.DiscordWebhook,
		}
		chatCfg := scanCfg
		inst.chatCfg = &chatCfg
		s.instancesMu.Lock()
		s.instances[instanceID] = inst
		s.instancesMu.Unlock()

		// Persist to disk so saved targets survive server restarts
		targetStr := strings.Join(req.Targets, ", ")
		savedDir := filepath.Join(s.dataDir, "_saved", instanceID)
		if err := os.MkdirAll(savedDir, 0755); err != nil {
			log.Printf("[ERROR] failed to create saved-target dir %s: %v", savedDir, err)
		} else {
			rec := &ScanRecord{
				ID:                       instanceID,
				Name:                     req.Name,
				Target:                   targetStr,
				Status:                   "saved",
				StartedAt:                now,
				ScanMode:                 req.ScanMode,
				Instruction:              req.Instruction,
				SeverityFilter:           req.SeverityFilter,
				Phases:                   req.Phases,
				ReconMode:                req.ReconMode,
				ScanIntensity:            req.ScanIntensity,
				CurrentPhase:             firstSelectedPhase(req.Phases),
				CompanyName:              req.CompanyName,
				LogoPath:                 req.LogoPath,
				DiscordWebhook:           req.DiscordWebhook,
				DiscordWebhookConfigured: req.DiscordWebhook != "" || s.discordWebhook != "",
			}
			s.saveScanRecordTo(rec, savedDir)
		}

		s.broadcastDashboard(WSEvent{
			Type:    "instance_started",
			Content: instanceID,
		})
		w.Header().Set("Content-Type", contentTypeJSON)
		json.NewEncoder(w).Encode(map[string]string{"status": "saved", "instance_id": instanceID})
		return
	}

	// Clear global stop flag so the new scan isn't immediately aborted
	// (fixes starvation bug where scans stay "pending" after Stop All)
	s.stopReq.Store(false)

	instanceID := randomSlug()
	req.Name = strings.TrimSpace(req.Name) // propagate name to running scans too
	go s.runMultiScan(req, &scanCfg, instanceID)

	w.Header().Set("Content-Type", contentTypeJSON)
	json.NewEncoder(w).Encode(map[string]string{"status": "started", "instance_id": instanceID})
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	s.stopReq.Store(true)

	// Cancel the current scan session context (interrupts LLM calls, tool execution)
	s.mu.Lock()
	cancel := s.cancelScan
	// Stop all tracked agents (safe for multi-instance)
	var agents []*agent.Agent
	for _, a := range s.currentAgents {
		agents = append(agents, a)
	}
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	for _, agnt := range agents {
		if agnt != nil {
			agnt.Stop()
		}
	}

	// Stop ALL running instances (use write lock since we're modifying instance state)
	s.instancesMu.Lock()
	for _, inst := range s.instances {
		inst.mu.Lock()
		if inst.Status == "running" || inst.Status == "pending" || inst.Status == "paused" {
			inst.Status = "stopped"
			inst.StopReason = "user_stopped"
			inst.FinishedAt = time.Now().Format(time.RFC3339Nano)
			if inst.cancel != nil {
				inst.cancel()
			}
			if inst.agent != nil {
				inst.agent.Stop()
			}
		}
		inst.mu.Unlock()
	}
	s.instancesMu.Unlock()

	// Kill all spawned processes as a safety net
	terminal.KillAllProcesses()

	s.broadcast(WSEvent{Type: "stopped", Content: "All instances stopped by user"})
	w.Header().Set("Content-Type", contentTypeJSON)
	json.NewEncoder(w).Encode(map[string]string{"status": "stopped"})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", contentTypeJSON)
	s.mu.RLock()
	scanID := s.currentScanID
	s.mu.RUnlock()

	// Count running instances
	s.instancesMu.RLock()
	runningCount := 0
	runningInstanceID := ""
	currentPhase := 0
	for _, inst := range s.instances {
		inst.mu.RLock()
		if inst.Status == "running" {
			runningCount++
			if runningInstanceID == "" {
				runningInstanceID = inst.ID
				currentPhase = inst.CurrentPhase
			}
		}
		inst.mu.RUnlock()
	}
	s.instancesMu.RUnlock()

	// Aggregate vulns across all active instances via their per-session context
	totalVulns := 0
	s.instancesMu.RLock()
	for _, inst := range s.instances {
		inst.mu.RLock()
		if inst.sctx != nil {
			totalVulns += len(reporting.GetVulnerabilitiesForContext(inst.sctx.ID))
		}
		inst.mu.RUnlock()
	}
	s.instancesMu.RUnlock()

	// Take a single atomic snapshot of safe counters so the values are
	// internally consistent (Task 11.4 / R9.5).
	counters := safe.Snapshot()
	allowList := sandbox.Default().Roots()
	readDeny := sandbox.Default().ReadDenyRoots()

	// vulns_persisted: total count from on-disk corpus across every scan
	// record. Stable across teardown — survives reporting.CleanupContext.
	// Additive change; the existing `vulns` field keeps its in-memory
	// semantics for backward compatibility. See Task 3.3 in
	// .kiro/specs/findings-consistency-and-pagination/tasks.md.
	persistedVulns := s.totalPersistedVulnCount()

	json.NewEncoder(w).Encode(map[string]any{
		"running":            s.running.Load() || runningCount > 0,
		"scan_id":            scanID,
		"instance_id":        runningInstanceID,
		"current_phase":      currentPhase,
		"vulns":              totalVulns,
		"vulns_persisted":    persistedVulns,
		"running_instances":  runningCount,
		"panics_recovered":   counters.PanicsRecovered,
		"path_rejections":    counters.PathRejections,
		"watchdog_kills":     counters.WatchdogKills,
		"admission_refusals": counters.AdmissionRefusals,
		"llm_inflight_cap":   resources.LLMInFlightCap(),
		"data_dir":           s.cfg.DataDir,
		"allow_list":         allowList,
		// read_deny is the deny-list applied to Filesystem_Tool reads.
		// Reads outside allow_list succeed by default; only paths under
		// these roots are rejected. Set XALGORIX_READ_DENY_LIST
		// (colon-separated) to extend the defaults.
		"read_deny": readDeny,
	})
}

// handleFindingsSummary returns a stable on-disk severity tally across
// every scan record under cfg.DataDir. Used by the WebUI Findings and
// Overview totals widgets to surface a counter that does NOT collapse
// when reporting.CleanupContext wipes in-memory stores during teardown.
//
// Counts are deduplicated by (target, endpoint, title, severity) — the
// same key the WebUI's dedupFindings helper uses. Without this, a
// vulnerability that recurs across N rescans of the same target would
// inflate the totals strip relative to the deduped row count rendered
// below it on /findings.
//
// Response shape:
//
//	{
//	  "totals": {"critical": N, "high": N, "medium": N, "low": N, "info": N},
//	  "as_of": "<RFC3339>",
//	  "etag": "<hex sha256>"
//	}
//
// Honors If-None-Match: returns 304 Not Modified when the etag matches.
// The etag is derived from the marshaled totals plus the seconds-truncated
// as_of timestamp, so it is stable for short polling windows but rotates
// at least once per second when totals change.
//
// See Task 3.2 in .kiro/specs/findings-consistency-and-pagination/tasks.md
// and Property 2 (counter monotonicity) in design.md.
func (s *Server) handleFindingsSummary(w http.ResponseWriter, r *http.Request) {
	totals := map[string]int{
		"critical": 0,
		"high":     0,
		"medium":   0,
		"low":      0,
		"info":     0,
	}

	// Wrap the iteration in safe.Recover so a corrupt scan record cannot
	// kill the handler. (defer + named recover keeps response writing in
	// scope even when the walk panics.)
	func() {
		defer safe.Recover("findings-summary", "")
		seen := make(map[string]struct{})
		for _, entry := range s.findAllScans() {
			for _, v := range entry.rec.Vulns {
				key := dedupFindingKey(entry.rec.Target, v)
				if _, dup := seen[key]; dup {
					continue
				}
				seen[key] = struct{}{}
				bucket := normalizeSeverityBucket(v.Severity)
				totals[bucket]++
			}
		}
	}()

	asOf := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)

	// etag: sha256 over (marshaled totals || as_of). Truncating as_of to
	// seconds keeps the etag stable for sub-second polling windows.
	totalsJSON, _ := json.Marshal(totals)
	hash := sha256.New()
	hash.Write(totalsJSON)
	hash.Write([]byte(asOf))
	etag := hex.EncodeToString(hash.Sum(nil))

	if match := r.Header.Get("If-None-Match"); match != "" && match == etag {
		w.Header().Set("ETag", etag)
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusNotModified)
		return
	}

	w.Header().Set("Content-Type", contentTypeJSON)
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "no-cache")
	json.NewEncoder(w).Encode(map[string]any{
		"totals": totals,
		"as_of":  asOf,
		"etag":   etag,
	})
}

// handleLegacyImportStatus exposes the in-memory legacy import counter
// surfaced once to the WebUI on the run that did the import. The count
// originates from importLegacyDataDir at startup; this endpoint just
// reads the cached value so the WebUI can render a one-time dismissible
// banner on first load.
//
// Response shape:
//
//	{"count": N, "dismissed": false}
//
// Methods:
//   - GET  → return the current state.
//   - POST → flip dismissed=true for the remainder of the process and
//     return the updated state. Restart re-shows the banner once.
//
// The dismissed flag is in-memory only; restart re-shows. When count==0
// the WebUI suppresses the banner outright (so dismissal of a zero
// state is a harmless no-op).
//
// See Task 5.2 in .kiro/specs/findings-consistency-and-pagination/tasks.md
// and Property 6 (legacy-import idempotence) in design.md.
func (s *Server) handleLegacyImportStatus(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.legacyImportMu.RLock()
		count := s.legacyImportCount
		dismissed := s.legacyImportDismissed
		s.legacyImportMu.RUnlock()

		w.Header().Set("Content-Type", contentTypeJSON)
		w.Header().Set("Cache-Control", "no-cache")
		json.NewEncoder(w).Encode(map[string]any{
			"count":     count,
			"dismissed": dismissed,
		})
	case http.MethodPost:
		s.legacyImportMu.Lock()
		s.legacyImportDismissed = true
		count := s.legacyImportCount
		dismissed := s.legacyImportDismissed
		s.legacyImportMu.Unlock()

		w.Header().Set("Content-Type", contentTypeJSON)
		w.Header().Set("Cache-Control", "no-cache")
		json.NewEncoder(w).Encode(map[string]any{
			"count":     count,
			"dismissed": dismissed,
		})
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

type scanSession struct {
	id                string
	target            string
	parentTarget      string // parent domain for subdomain scans (wildcard mode)
	scanDir           string
	cfg               *config.Config
	agent             *agent.Agent
	events            chan agent.Event
	record            *ScanRecord
	recordTokenOffset int
	server            *Server
	instruction       string
	name              string
	userInstruction   string
	severityFilter    []string
	discordWebhook    string
	discoveryMode     bool
	genReport         bool
	resetState        bool
	instanceID        string               // parent instance ID for multi-instance tracking
	scanMode          string               // single, wildcard, dast — persisted so dashboard shows correct mode
	sctx              *scanctx.ScanContext // per-session isolated state
	companyName       string               // report branding: company name
	logoPath          string               // report branding: logo path
	phases            []int                // selected methodology phases
	reconMode         string               // active or passive reconnaissance
	scanIntensity     string               // active or passive testing/scanning

	// llmClient, when non-nil, is a pre-built llm.Client carrying
	// a per-scan endpoint resolver derived from the originating
	// ScanRequest.ProviderProfile (B1). executeScanSession threads
	// it into agent.NewAgent via agent.WithLLMClient so the scan's
	// outbound traffic actually uses the operator's chosen
	// credentials. nil falls back to the agent's default
	// llm.NewClient(cfg) construction, preserving the prior
	// behavior for tests and CLI paths that have not opted in.
	llmClient *llm.Client

	// Wildcard lifecycle flags
	skipNotesCleanup     bool   // when true, don't delete notes store on cleanup (discovery phase)
	parentReportingCtxID string // stable context ID for accumulating vulns across wildcard subdomain scans
}

// cleanup tears down all per-session resources. Every sub-operation
// has its own panic guard so cleanup NEVER panics upward.
func (sess *scanSession) cleanup() {
	// Deactivate and close the per-session ScanContext (if set).
	// Close() calls Terminal.KillAll() and Browser.Close() internally,
	// so no redundant calls are needed below.
	if sess.sctx != nil {
		func() {
			defer logRecover("cleanup.scanctx.close")
			scanctx.Deactivate(sess.sctx.ID)
			sess.sctx.Close()
		}()
	}

	// Clean up tool-level context stores to prevent unbounded memory growth.
	// Each tool package maintains a map[contextID]→store that must be cleared.
	if sess.sctx != nil {
		// Panic-safe persistence (Property 4 / spec
		// findings-consistency-and-pagination Wave C 4.2): persist
		// any in-memory vulns reported via report_vulnerability into
		// the on-disk scan record, and merge this child session's
		// vulns into the parent reporting context, BEFORE we delete
		// the in-memory reporting store via CleanupContext below.
		//
		// Each merge runs in its own safe.Recover boundary so a
		// panic in one branch does not skip the other. Both merges
		// are idempotent (mergeReportedVulnerabilitiesIntoRecord
		// dedups via appendVulnSummaryUnique keyed on
		// title|target|endpoint|method|CVE; MergeVulnsToContext
		// skips ID duplicates and semantic duplicates), so even when
		// the success path has already saved a partial record this
		// deferred call is a no-op for vulns it has already
		// persisted.
		func() {
			defer safe.Recover("cleanup.scanrecord.merge", sess.sctx.ID)
			if sess.record == nil {
				return
			}
			before := len(sess.record.Vulns)
			mergeReportedVulnerabilitiesIntoRecord(sess.record, reporting.GetVulnerabilitiesForContext(sess.sctx.ID))
			if added := len(sess.record.Vulns) - before; added > 0 {
				log.Printf("[cleanup] Persisted %d in-memory vulns into scan.json for session %s", added, sess.sctx.ID)
			}
			sess.server.saveScanRecordTo(sess.record, sess.scanDir)
		}()

		// Wildcard vuln accumulation: merge this session's vulns into
		// the parent reporting context BEFORE we delete this session's
		// reporting store.
		if sess.parentReportingCtxID != "" {
			func() {
				defer safe.Recover("cleanup.reporting.merge", sess.sctx.ID)
				merged := reporting.MergeVulnsToContext(sess.sctx.ID, sess.parentReportingCtxID)
				if merged > 0 {
					log.Printf("[wildcard] Merged %d vulns from session %s into parent context %s", merged, sess.sctx.ID, sess.parentReportingCtxID)
				}
			}()
		}

		func() {
			defer logRecover("cleanup.reporting.cleanup")
			reporting.CleanupContext(sess.sctx.ID)
		}()
		if !sess.skipNotesCleanup {
			func() {
				defer logRecover("cleanup.notes.cleanup")
				notes.CleanupContext(sess.sctx.ID)
			}()
		} else {
			log.Printf("[wildcard] Skipping notes cleanup for discovery session %s (notes preserved for subdomain collection)", sess.sctx.ID)
		}
		func() {
			defer logRecover("cleanup.terminal.cleanup")
			terminal.CleanupContext(sess.sctx.ID)
		}()
		func() {
			defer logRecover("cleanup.browser.cleanup")
			browser.CleanupContext(sess.sctx.ID)
		}()
	}

	// Fallback process kill if sctx was never initialized
	if sess.sctx == nil {
		func() {
			defer logRecover("cleanup.terminal.killAll")
			terminal.KillAllProcesses()
		}()
	}

	// Stop agent if still running
	if sess.agent != nil {
		func() {
			defer logRecover("cleanup.agent.stop")
			sess.agent.Stop()
		}()
	}

	// Clear sub-agent state to prevent memory/goroutine leaks across scans.
	// Only safe when this is the sole running scan — global reset would corrupt
	// concurrent sessions.
	sess.server.instancesMu.RLock()
	runningCount := 0
	for _, inst := range sess.server.instances {
		inst.mu.RLock()
		if inst.Status == "running" {
			runningCount++
		}
		inst.mu.RUnlock()
	}
	sess.server.instancesMu.RUnlock()
	if runningCount <= 1 {
		func() {
			defer logRecover("cleanup.agentsgraph.reset")
			agentsgraph.Reset()
		}()
	}

	// Clear terminal working directory to prevent stale workdir leaking to next session
	func() {
		defer logRecover("cleanup.terminal.setWorkDir")
		if sess.sctx != nil && sess.sctx.Terminal != nil {
			sess.sctx.Terminal.SetWorkDir("")
		} else {
			terminal.SetWorkDir("") // fallback if sctx not initialized
		}
	}()

	// Clear server references under lock
	sess.server.mu.Lock()
	delete(sess.server.currentAgents, sess.id)
	sess.server.mu.Unlock()
}

func (s *Server) scanRecordForSession(sess *scanSession) *ScanRecord {
	startedAt := time.Now().Format(time.RFC3339)
	rec := s.freshScanRecordForSession(sess, startedAt)
	sess.recordTokenOffset = 0

	if sess.resetState {
		return rec
	}

	existing, ok := loadScanRecordFromDir(sess.scanDir)
	if !ok || existing == nil {
		return rec
	}
	rec = existing
	s.refreshResumedScanRecord(rec, sess, startedAt)
	sess.recordTokenOffset = rec.TotalTokens
	return rec
}

func (s *Server) freshScanRecordForSession(sess *scanSession, startedAt string) *ScanRecord {
	return &ScanRecord{
		ID:                       sess.id,
		InstanceID:               sess.instanceID,
		Name:                     sess.name,
		Target:                   sess.target,
		ParentTarget:             sess.parentTarget,
		ScanMode:                 sess.scanMode,
		Instruction:              sess.userInstruction,
		SeverityFilter:           append([]string(nil), sess.severityFilter...),
		DiscordWebhook:           sess.discordWebhook,
		DiscordWebhookConfigured: sess.discordWebhook != "" || s.discordWebhook != "",
		ReconMode:                normalizeActivityMode(sess.reconMode),
		ScanIntensity:            normalizeActivityMode(sess.scanIntensity),
		StartedAt:                startedAt,
		Status:                   "running",
		Events:                   []WSEvent{},
		Vulns:                    []VulnSummary{},
		CompanyName:              sess.companyName,
		LogoPath:                 sess.logoPath,
		Phases:                   append([]int(nil), sess.phases...),
		CurrentPhase:             firstSelectedPhase(sess.phases),
	}
}

func (s *Server) refreshResumedScanRecord(rec *ScanRecord, sess *scanSession, fallbackStartedAt string) {
	rec.ID = sess.id
	rec.InstanceID = sess.instanceID
	if sess.name != "" || rec.Name == "" {
		rec.Name = sess.name
	}
	rec.Target = sess.target
	rec.ParentTarget = sess.parentTarget
	rec.ScanMode = sess.scanMode
	if sess.userInstruction != "" || rec.Instruction == "" {
		rec.Instruction = sess.userInstruction
	}
	rec.SeverityFilter = append([]string(nil), sess.severityFilter...)
	rec.DiscordWebhook = sess.discordWebhook
	rec.DiscordWebhookConfigured = sess.discordWebhook != "" || s.discordWebhook != ""
	rec.ReconMode = normalizeActivityMode(sess.reconMode)
	rec.ScanIntensity = normalizeActivityMode(sess.scanIntensity)
	if rec.StartedAt == "" {
		rec.StartedAt = fallbackStartedAt
	}
	rec.Status = "running"
	rec.FinishedAt = ""
	rec.StopReason = ""
	if rec.Events == nil {
		rec.Events = []WSEvent{}
	}
	if rec.Vulns == nil {
		rec.Vulns = []VulnSummary{}
	}
	if sess.companyName != "" || rec.CompanyName == "" {
		rec.CompanyName = sess.companyName
	}
	if sess.logoPath != "" || rec.LogoPath == "" {
		rec.LogoPath = sess.logoPath
	}
	rec.Phases = append([]int(nil), sess.phases...)
	if rec.CurrentPhase == 0 || !phaseAllowed(sess.phases, rec.CurrentPhase) {
		rec.CurrentPhase = firstSelectedPhase(sess.phases)
	}
}

func mergeReportedVulnerabilitiesIntoRecord(rec *ScanRecord, reported []reporting.Vulnerability) {
	if rec == nil {
		return
	}
	existing := append([]VulnSummary(nil), rec.Vulns...)
	rec.Vulns = make([]VulnSummary, 0, len(existing)+len(reported))
	for _, vuln := range existing {
		appendVulnSummaryUnique(&rec.Vulns, vuln)
	}
	for _, vuln := range reported {
		appendVulnSummaryUnique(&rec.Vulns, vulnToSummary(vuln))
	}
}

// effectiveVulnCount returns the most stable counter source for an instance.
// Strategy: prefer in-memory while running (live), fall back to on-disk
// VulnCount once the scan is finished or torn down (stable across teardown).
//
// This consolidates the three triple-source assignments at the legacy
// VulnCount call sites (resume seeding and per-event status update),
// which previously caused visible counter drift as the scan moved between
// phases. See Property 2 (counter monotonicity) in
// .kiro/specs/findings-consistency-and-pagination/design.md.
//
// When sess is non-nil and the instance is actively running, the count
// comes from reporting.GetVulnerabilitiesForContext, preferring the
// parent reporting context when present (covers wildcard child sessions).
// In every other state — finished, stopped, errored, paused, torn down —
// the count comes from len(inst.Vulns), the on-disk-derived in-memory
// mirror that survives reporting.CleanupContext.
//
// The caller is responsible for holding inst.mu at the appropriate level
// (RLock to read inst.Status / inst.Vulns, Lock when assigning the
// returned value back into inst.VulnCount).
func (s *Server) effectiveVulnCount(inst *ScanInstance, sess *scanSession) int {
	if inst == nil {
		return 0
	}
	if sess != nil && inst.Status == "running" {
		ctxID := ""
		if sess.parentReportingCtxID != "" {
			ctxID = sess.parentReportingCtxID
		} else if sess.sctx != nil {
			ctxID = sess.sctx.ID
		}
		if ctxID != "" {
			return len(reporting.GetVulnerabilitiesForContext(ctxID))
		}
	}
	return len(inst.Vulns)
}

// totalPersistedVulnCount returns the total number of persisted (on-disk)
// vulnerabilities across every scan record under cfg.DataDir, deduplicated
// by (target, endpoint, title, severity). This is the stable on-disk
// corpus used by both /api/findings/summary and the vulns_persisted field
// on /api/status. The dedup matches the WebUI's dedupFindings helper so
// the totals strip and the row count never disagree. See Property 2
// (counter monotonicity) — the on-disk total is monotonic-non-decreasing
// across teardown because reporting.CleanupContext does not touch
// ScanRecord.Vulns.
func (s *Server) totalPersistedVulnCount() int {
	seen := make(map[string]struct{})
	for _, entry := range s.findAllScans() {
		for _, v := range entry.rec.Vulns {
			key := dedupFindingKey(entry.rec.Target, v)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
		}
	}
	return len(seen)
}

// dedupFindingKey computes the same lowercase (target, endpoint, title,
// severity) key the WebUI's dedupFindings helper uses, so the server
// counter sources and the WebUI row list are always in agreement.
//
// Severity is bucketed via normalizeSeverityBucket so "Informational",
// "info", and "" all collapse to "info" (mirrors the WebUI's
// normalizeSeverity).
func dedupFindingKey(target string, v VulnSummary) string {
	return strings.ToLower(strings.TrimSpace(target)) + "|" +
		strings.ToLower(strings.TrimSpace(v.Endpoint)) + "|" +
		strings.ToLower(strings.TrimSpace(v.Title)) + "|" +
		normalizeSeverityBucket(v.Severity)
}

// normalizeSeverityBucket folds free-form severity strings into one of
// the five canonical buckets. Mirrors the WebUI's normalizeSeverity so
// server-side dedup keys match client-side ones.
func normalizeSeverityBucket(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return "info"
	}
}

func (s *Server) seedResumeInstanceFromRecord(inst *ScanInstance, req ScanRequest) {
	if inst == nil || !req.IsResume || req.ResumeScanDir == "" {
		return
	}
	rec, ok := loadScanRecordFromDir(req.ResumeScanDir)
	if !ok || rec == nil {
		return
	}
	if rec.StartedAt != "" {
		inst.StartedAt = rec.StartedAt
	}
	if rec.Name != "" {
		inst.Name = rec.Name
	}
	if rec.Target != "" && strings.TrimSpace(inst.Targets) == "" {
		inst.Targets = rec.Target
	}
	if rec.ScanMode != "" {
		inst.ScanMode = rec.ScanMode
	}
	if rec.Instruction != "" {
		inst.Instruction = rec.Instruction
	}
	if len(rec.SeverityFilter) > 0 {
		inst.SeverityFilter = append([]string(nil), rec.SeverityFilter...)
	}
	if len(rec.Phases) > 0 {
		inst.Phases = append([]int(nil), rec.Phases...)
	}
	if rec.ReconMode != "" {
		inst.ReconMode = rec.ReconMode
	}
	if rec.ScanIntensity != "" {
		inst.ScanIntensity = rec.ScanIntensity
	}
	if rec.CompanyName != "" {
		inst.CompanyName = rec.CompanyName
	}
	if rec.LogoPath != "" {
		inst.LogoPath = rec.LogoPath
	}
	inst.Iterations = rec.Iterations
	inst.ToolCalls = rec.ToolCalls
	inst.TotalTokens = rec.TotalTokens
	inst.Vulns = append([]VulnSummary(nil), rec.Vulns...)
	// Resume path: scan is being seeded from on-disk record, no live session
	// exists yet, so effectiveVulnCount falls back to len(inst.Vulns).
	inst.VulnCount = s.effectiveVulnCount(inst, nil)
	if rec.CurrentPhase > 0 {
		inst.CurrentPhase = rec.CurrentPhase
	}
	events := rec.Events
	if len(events) > 2000 {
		events = events[len(events)-2000:]
	}
	inst.events = append([]WSEvent(nil), events...)
}

// executeScanSession runs a single scan in complete isolation.
// It NEVER panics upward — all panics are caught and logged.
func (s *Server) executeScanSession(sess *scanSession) {
	// IRONCLAD: This function NEVER panics upward.
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[CRITICAL] scanSession %s panicked: %v\n%s", sess.id, r, debug.Stack())
			if sess.instanceID != "" {
				s.broadcastToInstance(sess.instanceID, WSEvent{Type: "error", Content: fmt.Sprintf("⛔ Scan %s crashed: %v — continuing", sess.target, r)})
			} else {
				s.broadcast(WSEvent{Type: "error", Content: fmt.Sprintf("⛔ Scan %s crashed: %v — continuing", sess.target, r)})
			}
		}
		// ALWAYS clean up, whether normal exit or panic
		sess.cleanup()
	}()

	// 0. Create and activate a per-session ScanContext for isolation.
	//    This must happen BEFORE any tool state is touched.
	sctx := scanctx.New(sess.id, sess.scanDir)
	scanctx.Activate(sctx)
	sess.sctx = sctx
	log.Printf("[scanctx] Activated context %s for target %s (dir=%s)", sctx.ID, sess.target, sess.scanDir)

	// Panic-safe persistence: register the child→parent reporting mapping so
	// reporting.PromoteToParent runs incrementally on every report_vulnerability
	// call. CleanupContext clears the mapping on session teardown.
	if sess.parentReportingCtxID != "" {
		reporting.SetParentContext(sctx.ID, sess.parentReportingCtxID)
	}

	// Propagate ScanContext to parent instance (if multi-instance mode)
	if sess.instanceID != "" {
		s.instancesMu.RLock()
		if inst, ok := s.instances[sess.instanceID]; ok {
			inst.mu.Lock()
			inst.sctx = sctx
			inst.mu.Unlock()
		}
		s.instancesMu.RUnlock()
	}

	// 1. Reset per-context state if requested (context-aware)
	if sess.resetState {
		func() {
			defer logRecover("session.resetContextState")
			reporting.ResetVulnerabilitiesForContext(sctx.ID)
			notes.ResetNotesForContext(sctx.ID)
		}()
	}

	// 1b. Configure notes disk persistence → saves notes.json in scan directory
	notes.SetPersistPathForContext(sctx.ID, sess.scanDir)
	if !sess.resetState {
		// Resume scenario: load previously saved notes from disk
		notes.LoadFromDiskForContext(sctx.ID)
	}

	// 2. Set working directory (context-aware)
	sctx.Terminal.SetWorkDir(sess.scanDir)
	sctx.Browser.SetSessionPath(sess.scanDir)

	// 3. Create agent with session's config AND ScanContext.
	// When the per-scan code path supplied a pre-resolved llm.Client
	// (B1: provider_profile-aware endpoint), thread it through
	// agent.WithLLMClient so the agent's outbound traffic actually
	// uses the operator's chosen credentials. A nil llmClient falls
	// back to the agent's default llm.NewClient(cfg) construction,
	// preserving the legacy behavior for tests / CLI / call sites
	// that have not opted in.
	events := make(chan agent.Event, 512)
	sess.events = events
	agentOpts := []any{sctx}
	if sess.llmClient != nil {
		agentOpts = append(agentOpts, agent.WithLLMClient(sess.llmClient))
	}
	agnt := agent.NewAgent(sess.cfg, "XalgorixAgent", events, scopeguard.Config{
		BindAddr: s.cfg.BindAddr,
		Port:     s.port,
	}, agentOpts...)
	agnt.SetPhaseRestrictions(sess.phases)
	agnt.SetActivityPolicy(sess.reconMode, sess.scanIntensity, []string{sess.target, sess.parentTarget})
	if sess.discoveryMode || isReconReportOnlyPhaseSelection(sess.phases) {
		agnt.SetDiscoveryMode(true)
	}
	sess.agent = agnt

	// Store agent ref on server for handleStop/handleChat (under lock)
	s.mu.Lock()
	s.currentScanDir = sess.scanDir
	s.currentScanID = sess.id
	s.currentAgents[sess.id] = agnt
	s.mu.Unlock()

	// Register agent with parent instance if applicable
	if sess.instanceID != "" {
		s.instancesMu.RLock()
		if inst, ok := s.instances[sess.instanceID]; ok {
			inst.mu.Lock()
			inst.agent = agnt
			inst.scanDir = sess.scanDir
			inst.lastSessionTokens = 0 // reset token delta for this new session/phase
			inst.mu.Unlock()
		}
		s.instancesMu.RUnlock()
	}

	// 4. Initialize scan record. Resume paths preserve previously persisted
	// events, vulnerabilities, counters, and sub-scan progress.
	sess.record = s.scanRecordForSession(sess)
	s.saveScanRecordTo(sess.record, sess.scanDir)

	// 5. Event processing goroutine — drains events and broadcasts to WebSocket.
	// Thinking events from LLM streaming are buffered and coalesced to avoid
	// flooding the UI with per-token fragments.
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[PANIC] Event processor panicked: %v — continuing\n%s", r, debug.Stack())
			}
		}() // never let panic escape event processor

		// Thinking coalescing buffer
		var thinkBuf strings.Builder // accumulates consecutive thinking deltas
		var thinkStart time.Time     // timestamp of first delta in current buffer
		var thinkAgentID string      // agent_id of the current thinking sequence
		flushThinking := func() {
			if thinkBuf.Len() == 0 {
				return
			}
			content := thinkBuf.String()
			thinkBuf.Reset()
			// Trim extremely long thinking blocks to keep WS messages reasonable
			const maxThinkingLen = 8000
			if len(content) > maxThinkingLen {
				content = content[:maxThinkingLen] + "\n... (truncated)"
			}
			merged := agent.Event{
				Type:      "thinking",
				Content:   content,
				AgentID:   thinkAgentID,
				Timestamp: thinkStart,
			}
			s.processEvent(merged, sess)
			thinkAgentID = ""
		}

		for evt := range events {
			if evt.Type == "thinking" {
				// Check if this is an iteration marker (e.g. "Iteration 5/50")
				// — these are standalone, not streaming deltas, so flush
				// previous buffer and emit immediately.
				isMarker := strings.HasPrefix(evt.Content, "Iteration ") ||
					strings.Contains(evt.Content, "Phase ") ||
					strings.Contains(evt.Content, "🎯") ||
					strings.Contains(evt.Content, "⚠️")
				if isMarker {
					flushThinking()
					s.processEvent(evt, sess)
					continue
				}
				// Streaming delta — buffer it
				if thinkBuf.Len() == 0 {
					thinkStart = evt.Timestamp
					thinkAgentID = evt.AgentID
				}
				thinkBuf.WriteString(evt.Content)
				// Flush early if buffer is getting large or content ends with
				// a tool call opening tag (indicating LLM finished thinking).
				if thinkBuf.Len() >= 6000 ||
					strings.Contains(evt.Content, "</tool_call") ||
					strings.HasSuffix(evt.Content, "```") {
					flushThinking()
				}
			} else {
				// Non-thinking event: flush any buffered thinking first
				flushThinking()
				s.processEvent(evt, sess)
			}
		}
		// Flush any remaining buffered thinking
		flushThinking()
	}()

	// 6. Build instruction with severity filter
	instruction := sess.instruction

	// 7. Run agent (blocks until finished or stopped)
	agnt.Run([]string{sess.target}, instruction)

	// 8. Close events channel and wait for event processor to drain
	close(events)
	<-done

	if status, stopReason := s.instanceRunStatus(sess.instanceID); isInterruptedInstanceStatus(status) {
		sess.record.Status = status
		sess.record.StopReason = stopReason
		sess.record.FinishedAt = time.Now().Format(time.RFC3339)
		// NOTE: in-memory→record merge and child→parent reporting merge
		// are deferred to sess.cleanup() (Wave C 4.2) so they survive an
		// agent panic. The deferred path is idempotent: merge dedups by
		// vuln summary key and MergeVulnsToContext skips ID/semantic
		// duplicates, so the success path merges exactly once.
		s.saveScanRecordTo(sess.record, sess.scanDir)
		return
	}

	// 9. Finalize record
	sess.record.Status = "finished"
	sess.record.FinishedAt = time.Now().Format(time.RFC3339)

	// NOTE: merges are deferred to sess.cleanup() (Wave C 4.2) under
	// safe.Recover boundaries to guarantee panic-safe persistence. Both
	// mergeReportedVulnerabilitiesIntoRecord and MergeVulnsToContext are
	// idempotent (each entry keyed by vuln id / summary tuple), so the
	// clean-finish path runs the merges exactly once via cleanup().

	s.saveScanRecordTo(sess.record, sess.scanDir)

	// 10. Generate report if requested (always generate, even for clean scans)
	if sess.genReport {
		if p, err := s.generateReportAt(sess.record, sess.scanDir); err == nil {
			log.Printf("PDF report saved: %s", p)
			vulnCount := len(sess.record.Vulns)
			if vulnCount > 0 {
				desc := fmt.Sprintf("**Target:** %s\n**Vulnerabilities:** %d found\n**Completed at:** %s",
					sess.target, vulnCount, time.Now().Format("15:04:05 MST"))
				s.sendDiscordWithFile(0x3b82f6, "✅ Scan Finished - Report Ready", desc, p)
			} else {
				desc := fmt.Sprintf("**Target:** %s\n**Result:** No vulnerabilities found (clean scan)\n**Completed at:** %s",
					sess.target, time.Now().Format("15:04:05 MST"))
				s.sendDiscordWithFile(0x2dd4bf, "✅ Scan Finished - Clean Report", desc, p)
			}
			if sess.instanceID != "" {
				reportEvt := WSEvent{Type: "report_ready", Content: fmt.Sprintf("/api/report/%s", sess.id)}
				if phaseAllowed(sess.phases, 22) {
					reportEvt.CurrentPhase = 22
				}
				s.broadcastToInstance(sess.instanceID, reportEvt)
			} else {
				s.broadcast(WSEvent{Type: "report_ready", Content: fmt.Sprintf("/api/report/%s", sess.id)})
			}
		} else {
			log.Printf("Failed to generate PDF report: %v", err)
		}
	}
}

// processEvent handles a single agent event — forwards to WebSocket, updates scan record, sends Discord.
func (s *Server) processEvent(evt agent.Event, sess *scanSession) {
	wsEvt := WSEvent{
		Type:        evt.Type,
		Content:     evt.Content,
		ToolName:    evt.ToolName,
		ToolArgs:    evt.ToolArgs,
		AgentID:     evt.AgentID,
		Timestamp:   evt.Timestamp.Format(time.RFC3339),
		TotalTokens: evt.TotalTokens,
	}

	if evt.Type == "tool_result" {
		wsEvt.Output = evt.ToolResult.Output
		wsEvt.Error = evt.ToolResult.Error

		// Determine tool status for mind-map display
		if strings.Contains(wsEvt.Output, "⛔") && (strings.Contains(wsEvt.Output, "BLOCKED") || strings.Contains(wsEvt.Output, "blocked")) {
			wsEvt.ToolStatus = "blocked"
		} else if evt.ToolResult.Error != "" || strings.Contains(wsEvt.Output, "TIMEOUT") || strings.Contains(wsEvt.Error, "timeout") {
			wsEvt.ToolStatus = "error"
		} else {
			wsEvt.ToolStatus = "success"
		}

		// Push vuln to UI in real-time when report_vulnerability succeeds
		if evt.ToolName == "report_vulnerability" && evt.ToolResult.Error == "" {
			vulnID, reported := metadataString(evt.ToolResult.Metadata, "vuln_id")
			if !reported {
				log.Printf("[VULN] report_vulnerability returned without a new vuln_id; not broadcasting stored vuln again")
			} else {
				vulns := reporting.GetVulnerabilitiesForContext(sess.sctx.ID)
				log.Printf("[VULN] report_vulnerability tool created %s, vulns in list: %d", vulnID, len(vulns))
				latest, found := findReportedVulnerabilityByID(vulns, vulnID)
				if !found {
					log.Printf("[VULN] report_vulnerability metadata referenced %s, but it was not found in context %s", vulnID, sess.sctx.ID)
				} else {
					vs := vulnToSummary(latest)
					log.Printf("[VULN] Latest vuln: %s %s (CVSS %.1f)", vs.Severity, vs.Title, vs.CVSS)

					// Severity filter enforcement strictly at the UI layer
					allowed := true
					if len(sess.severityFilter) > 0 {
						allowed = false
						for _, sev := range sess.severityFilter {
							if strings.EqualFold(sev, vs.Severity) {
								allowed = true
								break
							}
						}
						log.Printf("[VULN] Severity filter active: filter=%v, allowed=%v", sess.severityFilter, allowed)
					}

					if allowed {
						if appendVulnSummaryUnique(&sess.record.Vulns, vs) {
							wsEvt.Vulns = []VulnSummary{vs}
							log.Printf("[VULN] Vuln broadcast real-time: %s %s", vs.Severity, vs.Title)

							// Discord: vulnerability found (respects XALGORIX_DISCORD_MIN_SEVERITY)
							sevColor := 0xef4444 // red for critical/high
							switch vs.Severity {
							case "medium":
								sevColor = 0xd97706
							case "low", "info":
								sevColor = 0x3b82f6
							}
							var details strings.Builder
							details.WriteString(fmt.Sprintf("**%s**\n\n", vs.Title))
							if vs.Description != "" {
								details.WriteString(fmt.Sprintf("📝 **Description:**\n%s\n\n", vs.Description))
							}
							if vs.Endpoint != "" {
								details.WriteString(fmt.Sprintf("🔗 **Endpoint:** `%s`\n", vs.Endpoint))
							}
							if vs.Method != "" {
								details.WriteString(fmt.Sprintf("📡 **Method:** `%s`\n", vs.Method))
							}
							if vs.CVE != "" {
								details.WriteString(fmt.Sprintf("🏷️ **CVE:** `%s`\n", vs.CVE))
							}
							details.WriteString(fmt.Sprintf("📊 **CVSS:** `%.1f` | **Severity:** `%s`\n\n", vs.CVSS, strings.ToUpper(vs.Severity)))
							if vs.Impact != "" {
								details.WriteString(fmt.Sprintf("💥 **Impact:**\n%s\n\n", vs.Impact))
							}
							if vs.TechnicalAnalysis != "" {
								details.WriteString(fmt.Sprintf("🔬 **Technical Analysis:**\n%s\n\n", vs.TechnicalAnalysis))
							}
							if vs.PoCDescription != "" {
								details.WriteString(fmt.Sprintf("🧪 **PoC:**\n%s\n", vs.PoCDescription))
							}
							if vs.PoCScript != "" {
								poc := vs.PoCScript
								if len(poc) > 800 {
									poc = poc[:800] + "\n... (truncated)"
								}
								details.WriteString(fmt.Sprintf("```\n%s\n```\n\n", poc))
							}
							if vs.Remediation != "" {
								details.WriteString(fmt.Sprintf("🛡️ **Remediation:**\n%s", vs.Remediation))
							}
							// Apply Discord minimum severity filter
							if severityMeetsThreshold(vs.Severity, s.discordMinSeverity) {
								s.sendDiscord(sevColor, fmt.Sprintf("🐛 %s Vulnerability Found", strings.ToUpper(vs.Severity)), details.String())
							} else {
								log.Printf("[DISCORD] Skipping %s vuln notification (min severity: %s)", vs.Severity, s.discordMinSeverity)
							}
							// Multi-channel notification: vulnerability found
							s.dispatchNotification(NotifyMessage{
								Event:     NotifyVulnFound,
								Timestamp: time.Now().Format(time.RFC3339),
								ScanID:    sess.id,
								Target:    sess.target,
								Title:     fmt.Sprintf("%s Vulnerability Found", strings.ToUpper(vs.Severity)),
								Body:      details.String(),
								Severity:  vs.Severity,
								Color:     sevColor,
							})
						} else {
							log.Printf("[VULN] Skipping duplicate vuln already present in session record: %s %s", vs.ID, vs.Title)
						}
					} else {
						log.Printf("[VULN] Vuln filtered out by severity: %s (filter: %v)", vs.Severity, sess.severityFilter)
					}
				}
			}
		}
	}

	if phase := inferCurrentPhase(wsEvt, sess.phases); phase > 0 {
		wsEvt.CurrentPhase = phase
		if sess.record != nil {
			sess.record.CurrentPhase = phase
		}
	}

	if evt.Type == "finished" {
		// Build set of vulns already broadcast in real-time to avoid duplicates
		seen := make(map[string]bool)
		for _, v := range sess.record.Vulns {
			seen[vulnSummaryKey(v)] = true
		}
		vulns := reporting.GetVulnerabilitiesForContext(sess.sctx.ID)
		log.Printf("[VULN] Finished event: total vulns in system: %d, already broadcast: %d", len(vulns), len(seen))
		for _, v := range vulns {
			vs := vulnToSummary(v)
			if seen[vulnSummaryKey(vs)] {
				log.Printf("[VULN] Finished: skipping already-broadcast vuln: %s %s", v.ID, v.Title)
				continue
			}
			allowed := true
			if len(sess.severityFilter) > 0 {
				allowed = false
				for _, sev := range sess.severityFilter {
					if strings.EqualFold(sev, vs.Severity) {
						allowed = true
						break
					}
				}
			}
			if allowed {
				wsEvt.Vulns = append(wsEvt.Vulns, vs)
				seen[vulnSummaryKey(vs)] = true
				log.Printf("[VULN] Finished: adding new vuln to final broadcast: %s %s", vs.Severity, vs.Title)
			} else {
				log.Printf("[VULN] Finished: filtered vuln (not added to broadcast): %s (filter: %v)", vs.Severity, sess.severityFilter)
			}
		}
		log.Printf("[VULN] Finished: total vulns in final broadcast: %d", len(wsEvt.Vulns))
	}

	// Track stats on per-session record
	if evt.Type == "thinking" {
		sess.record.Iterations++
	}
	if evt.Type == "tool_call" {
		sess.record.ToolCalls++
	}
	if evt.TotalTokens > 0 {
		sess.record.TotalTokens = sess.recordTokenOffset + evt.TotalTokens
	}

	// Update parent instance stats — ACCUMULATE across sessions (phases/subdomains),
	// don't overwrite. Each subdomain scan creates a fresh scanSession with zeroed
	// counters, so we increment the instance counters on each event.
	if sess.instanceID != "" {
		s.instancesMu.RLock()
		if inst, ok := s.instances[sess.instanceID]; ok {
			inst.mu.Lock()
			if evt.Type == "thinking" {
				inst.Iterations++
			}
			if evt.Type == "tool_call" {
				inst.ToolCalls++
			}
			if evt.TotalTokens > 0 {
				// Tokens are cumulative within a session but reset between sessions,
				// so we track the delta
				inst.TotalTokens += evt.TotalTokens - inst.lastSessionTokens
				inst.lastSessionTokens = evt.TotalTokens
			}
			// Vulns: route through effectiveVulnCount so the counter source
			// is consistent across the scan lifecycle. While running, this
			// returns the in-memory count (parent context for wildcard child
			// sessions, session context otherwise); after teardown the
			// helper falls back to len(inst.Vulns). See Task 3.1 in
			// .kiro/specs/findings-consistency-and-pagination/tasks.md.
			inst.VulnCount = s.effectiveVulnCount(inst, sess)
			inst.mu.Unlock()
		}
		s.instancesMu.RUnlock()
	}

	// Accumulate events for persistence (limit stored output size)
	savedEvt := wsEvt
	if len(savedEvt.Output) > 500 {
		savedEvt.Output = savedEvt.Output[:500] + "..."
	}
	sess.record.Events = append(sess.record.Events, savedEvt)

	// Periodically save scan record (every 10 events)
	if len(sess.record.Events)%10 == 0 {
		s.saveScanRecordTo(sess.record, sess.scanDir)
	}

	// Use instance-scoped broadcasting
	log.Printf("[VULN] Broadcasting: type=%s, instanceID=%s, vulns=%d", evt.Type, sess.instanceID, len(wsEvt.Vulns))
	if sess.instanceID != "" {
		s.broadcastToInstance(sess.instanceID, wsEvt)
	} else {
		s.broadcast(wsEvt)
	}
}

// buildSeverityPrefix creates the severity filter instruction prefix.
func buildSeverityPrefix(severityFilter []string) string {
	severityText := "CRITICAL INSTRUCTION: You MUST ONLY look for and report "
	severities := make([]string, len(severityFilter))
	copy(severities, severityFilter)
	severityText += strings.Join(severities, " and ") + " severity vulnerabilities. "
	severityText += "DO NOT report, investigate, or mention any LOW severity, INFORMATIONAL, or INFO findings. "
	severityText += "Ignore any potential LOW/INFO issues - they are out of scope for this engagement. "
	severityText += "Focus ONLY on: " + strings.Join(severities, ", ") + "."
	return severityText
}

func firstSelectedPhase(phases []int) int {
	if len(phases) == 0 {
		return 1
	}
	first := 0
	for _, phase := range phases {
		if phase < 1 || phase > 22 {
			continue
		}
		if first == 0 || phase < first {
			first = phase
		}
	}
	if first == 0 {
		return 1
	}
	return first
}

func phaseAllowed(phases []int, phase int) bool {
	if phase < 1 || phase > 22 {
		return false
	}
	if len(phases) == 0 {
		return true
	}
	for _, allowed := range phases {
		if allowed == phase {
			return true
		}
	}
	return false
}

func isReconReportOnlyPhaseSelection(phases []int) bool {
	if len(phases) == 0 {
		return false
	}
	for _, phase := range phases {
		if phase != 1 && phase != 22 {
			return false
		}
	}
	return true
}

var phaseMentionRe = regexp.MustCompile(`(?i)\bphase\s+([0-9]{1,2})\b`)

func inferCurrentPhase(evt WSEvent, allowed []int) int {
	if phase := parsePhaseMention(evt.Content); phaseAllowed(allowed, phase) {
		return phase
	}
	switch evt.Type {
	case "queue_started", "target_started", "scan_started":
		return firstSelectedPhase(allowed)
	case "queue_finished", "report_ready":
		if phaseAllowed(allowed, 22) {
			return 22
		}
	}

	if evt.Type != "tool_call" {
		return 0
	}
	args := strings.ToLower(strings.Join(mapValues(evt.ToolArgs), " "))

	switch {
	case strings.Contains(args, "sqlmap") || strings.Contains(args, "dalfox") ||
		strings.Contains(args, "union select") || strings.Contains(args, "<script") ||
		strings.Contains(args, "sleep("):
		if phaseAllowed(allowed, 6) {
			return 6
		}
	case strings.Contains(args, "ffuf") || strings.Contains(args, "gobuster") ||
		strings.Contains(args, "dirsearch") || strings.Contains(args, "feroxbuster"):
		if phaseAllowed(allowed, 3) {
			return 3
		}
	case strings.Contains(args, "ssrf") || strings.Contains(args, "169.254.169.254"):
		if phaseAllowed(allowed, 7) {
			return 7
		}
	case strings.Contains(args, "idor") || strings.Contains(args, "authorization") ||
		strings.Contains(args, "role=admin"):
		if phaseAllowed(allowed, 8) {
			return 8
		}
	case strings.Contains(args, "graphql") || strings.Contains(args, "/api/"):
		if phaseAllowed(allowed, 9) {
			return 9
		}
	case strings.Contains(args, "cors") || strings.Contains(args, "cookie"):
		if phaseAllowed(allowed, 4) {
			return 4
		}
	case strings.Contains(args, "login") || strings.Contains(args, "session") ||
		strings.Contains(args, "agentmail"):
		if phaseAllowed(allowed, 5) {
			return 5
		}
	case strings.Contains(args, "nmap") || strings.Contains(args, "naabu") ||
		strings.Contains(args, "masscan") || strings.Contains(args, "dig ") ||
		strings.Contains(args, "nslookup") || strings.Contains(args, "host ") ||
		strings.Contains(args, "whatweb") || strings.Contains(args, "wappalyzer") ||
		strings.Contains(args, "httpx") || strings.Contains(args, "wafw00f") ||
		strings.Contains(args, "subfinder") || strings.Contains(args, "amass") ||
		strings.Contains(args, "crt.sh"):
		if phaseAllowed(allowed, 1) {
			return 1
		}
	}

	return 0
}

func parsePhaseMention(text string) int {
	match := phaseMentionRe.FindStringSubmatch(text)
	if len(match) != 2 {
		return 0
	}
	var phase int
	if _, err := fmt.Sscanf(match[1], "%d", &phase); err != nil {
		return 0
	}
	if phase < 1 || phase > 22 {
		return 0
	}
	return phase
}

func mapValues(values map[string]string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, value)
	}
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ────────────────────────────────────────────────────────
// runMultiScan — orchestrates scanning across all targets
// ────────────────────────────────────────────────────────

// runMultiScan processes targets sequentially, one at a time.
// Each target is scanned in a fully isolated scanSession.
func (s *Server) runMultiScan(req ScanRequest, scanCfg *config.Config, instanceIDs ...string) {
	normalizeScanRequestActivity(&req)

	// Defensively flatten req.Targets in case the frontend or API sent them as a comma-separated mega string
	var cleanTargets []string
	for _, raw := range req.Targets {
		fields := strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == ' ' || r == ';' || r == '\n' || r == '\r' || r == '\t'
		})
		for _, f := range fields {
			if f != "" {
				cleanTargets = append(cleanTargets, f)
			}
		}
	}

	// Filter out local/internal targets to prevent self-scanning
	var safeTargets []string
	for _, t := range cleanTargets {
		if s.isBlockedTarget(t) {
			log.Printf("[BLOCKLIST] Skipping blocked target: %s (local/internal IP or self-listener)", t)
		} else {
			safeTargets = append(safeTargets, t)
		}
	}
	if len(safeTargets) < len(cleanTargets) {
		log.Printf("[BLOCKLIST] Filtered %d blocked targets, %d remaining", len(cleanTargets)-len(safeTargets), len(safeTargets))
	}
	req.Targets = safeTargets

	// Create instance ID immediately
	var instanceID string
	if len(instanceIDs) > 0 && instanceIDs[0] != "" {
		instanceID = instanceIDs[0]
	} else {
		instanceID = randomSlug()
	}
	log.Printf("[INSTANCE] runMultiScan START instanceID=%s name=%q targets=%v (reused=%v)",
		instanceID, req.Name, safeTargets, len(instanceIDs) > 0 && instanceIDs[0] != "")

	// Register instance as pending initially
	instance := &ScanInstance{
		ID:             instanceID,
		Name:           req.Name,
		Targets:        strings.Join(req.Targets, ", "),
		Status:         "pending",
		StartedAt:      time.Now().Format(time.RFC3339Nano),
		ScanMode:       req.ScanMode,
		Instruction:    req.Instruction,
		SeverityFilter: req.SeverityFilter,
		Phases:         req.Phases,
		ReconMode:      req.ReconMode,
		ScanIntensity:  req.ScanIntensity,
		CurrentPhase:   firstSelectedPhase(req.Phases),
		CompanyName:    req.CompanyName,
		LogoPath:       req.LogoPath,
		DiscordWebhook: req.DiscordWebhook,
	}
	s.seedResumeInstanceFromRecord(instance, req)
	chatCfg := *scanCfg
	instance.chatCfg = &chatCfg
	s.instancesMu.Lock()
	s.instances[instanceID] = instance
	s.instancesMu.Unlock()

	// Broadcast to dashboard
	s.broadcastDashboard(WSEvent{Type: "instance_started", Content: instanceID})

	// Register cleanup before the queue wait loop so pending instances that
	// are stopped early still release server-side references.
	ranScan := false
	panicRecovered := false
	defer func() {
		if r := recover(); r != nil {
			panicRecovered = true
			log.Printf("[CRITICAL] runMultiScan goroutine panicked: %v\n%s", r, debug.Stack())
			s.broadcastToInstance(instanceID, WSEvent{Type: "error", Content: fmt.Sprintf("⛔ Scan goroutine crashed: %v — cleaning up", r)})
		}

		// Mark instance as finished (if still running)
		instance.mu.Lock()
		if instance.Status == "running" {
			if panicRecovered {
				instance.Status = "stopped"
				instance.StopReason = "panic_recovered"
			} else {
				instance.Status = "finished"
			}
		}
		instance.FinishedAt = time.Now().Format(time.RFC3339)
		instance.agent = nil
		instance.cancel = nil
		instance.sctx = nil
		instance.mu.Unlock()

		// Full post-scan cleanup only when the scan actually ran.
		// Pending→stopped instances skip queue/agent teardown since
		// they never acquired resources.
		if ranScan {
			// Only clear queue state when the scan really finished. Paused,
			// panicked, and signal-stopped scans keep it for resume.
			preserveQueue := false
			instance.mu.RLock()
			preserveQueue = shouldPreserveQueueStateOnExit(instance.Status, instance.StopReason, panicRecovered)
			instance.mu.RUnlock()
			if !preserveQueue {
				s.clearQueueState(instanceID)
			} else {
				log.Printf("[AUTO-RESUME] Preserving queue state after interrupted scan")
			}
		}

		// Always clean up server references (safe even if never set)
		s.mu.Lock()
		if s.currentScanID == instanceID {
			s.cancelScan = nil
			delete(s.currentAgents, instanceID)
		}
		s.mu.Unlock()

		instance.mu.RLock()
		finalStatus := instance.Status
		finalStopReason := instance.StopReason
		instance.mu.RUnlock()
		if finalStatus == "paused" {
			s.markQueueStatePaused(instanceID)
		}
		queueDoneEvt := WSEvent{Type: "queue_finished", Content: "Scan queue ended"}
		switch finalStatus {
		case "paused":
			queueDoneEvt = WSEvent{Type: "paused", Content: "Scan queue paused"}
		case "stopped":
			if strings.HasPrefix(finalStopReason, "signal_") || finalStopReason == "panic_recovered" {
				queueDoneEvt = WSEvent{Type: "stopped", Content: "Scan queue interrupted; resume state saved"}
			} else {
				queueDoneEvt = WSEvent{Type: "stopped", Content: "Scan queue stopped"}
			}
		default:
			if phaseAllowed(req.Phases, 22) {
				queueDoneEvt.CurrentPhase = 22
			}
		}
		s.broadcastToInstance(instanceID, queueDoneEvt)
		s.broadcastDashboard(WSEvent{Type: "instance_updated", Content: instanceID})
		time.Sleep(500 * time.Millisecond)

		// Only set running=false if no other instances are running
		s.instancesMu.RLock()
		stillRunning := false
		for _, inst := range s.instances {
			inst.mu.RLock()
			isRunning := inst.Status == "running" && inst.ID != instanceID
			inst.mu.RUnlock()
			if isRunning {
				stillRunning = true
				break
			}
		}
		s.instancesMu.RUnlock()
		if !stillRunning {
			s.running.Store(false)
		}
		// Wake exactly one admission waiter (if any) now that this
		// instance has finished and a slot is free. Non-blocking send:
		// the channel is buffered to len=1 so a single pending wake is
		// always queued; additional terminate signals while a wake is
		// already pending are intentionally collapsed (the recipient
		// will re-check via runningCount and either admit or wait
		// again on the safety-net ticker). This wake fires regardless
		// of whether the scan finished, errored, was stopped, or
		// panicked, because it lives in the unconditional defer.
		// (Task 11.2 / R3.2, R3.6 / Property 5.)
		select {
		case s.admissionWake <- struct{}{}:
		default:
		}
		log.Printf("[INFO] runMultiScan instance %s exited (ranScan=%v)", instanceID, ranScan)
	}()

	// Wait in queue until slot is available.
	// CRITICAL: The slot check + status transition MUST be atomic under a single
	// Lock to prevent a TOCTOU race where two goroutines both see runningCount=0
	// and start simultaneously, causing mutual process kills.
	//
	// Wakeup model (Task 11.2 / R3.2, R3.6): instead of busy-sleeping for 2s
	// between admission attempts, we park on a select that wakes when
	// (a) another instance terminates and signals s.admissionWake (fair
	// wakeup — exactly one waiter per terminate), (b) the 2s ticker fires
	// as a safety-net, or (c) the server is shutting down. The top of the
	// loop re-checks per-instance and global stop flags after every wake.
	admissionTicker := time.NewTicker(2 * time.Second)
	defer admissionTicker.Stop()
	for {
		// Check if THIS instance was stopped (via per-instance stop API)
		instance.mu.RLock()
		stopped := instance.Status == "stopped"
		instance.mu.RUnlock()
		if stopped {
			// Early return — defer is already registered and will clean up
			return
		}

		// Also check global stop (user clicked "stop all")
		if s.stopReq.Load() {
			instance.mu.Lock()
			if instance.Status == "pending" {
				instance.Status = "stopped"
				instance.StopReason = "user_stopped"
				instance.FinishedAt = time.Now().Format(time.RFC3339)
			}
			instance.mu.Unlock()
			// Early return — defer is already registered and will clean up
			return
		}

		// ATOMIC: Check resource availability AND transition to running under a single lock.
		// This eliminates the TOCTOU race window between resource check and status update.
		gotSlot := false
		s.instancesMu.Lock()
		runningCount := 0
		for _, inst := range s.instances {
			inst.mu.RLock()
			if inst.Status == "running" {
				runningCount++
			}
			inst.mu.RUnlock()
		}
		canAdmit, reason := resources.CanAdmitScan(runningCount)
		if canAdmit && instance.Status == "pending" {
			instance.Status = "running"
			instance.StartedAt = time.Now().Format(time.RFC3339)
			gotSlot = true
			log.Printf("[ADMIT] Scan %s started (running: %d) — %s", instanceID, runningCount+1, reason)
		}
		s.instancesMu.Unlock()

		if gotSlot {
			break
		}
		// Admission refused — record the event and emit a structured INFO log.
		// Each refusal observation is a distinct event; ticker cadence keeps
		// counter growth proportional to wait time, while admissionWake
		// signals collapse multiple near-simultaneous terminates into a
		// single fair wakeup for the next waiter.
		safe.IncAdmissionRefusal()
		ceiling, _ := resources.EffectiveMaxInstances()
		level, _ := resources.CurrentLevel()
		log.Printf("[admission] refused level=%s reason=%q ceiling=%d running=%d scan=%s",
			level.String(), reason, ceiling, runningCount, instanceID)

		// Park on the wake channel, the safety-net ticker, or shutdown.
		select {
		case <-s.admissionWake:
			// A peer instance freed a slot — re-check immediately.
		case <-admissionTicker.C:
			// Periodic safety-net wake; prevents indefinite waits if a
			// signal is ever missed (e.g. concurrent terminates collapse
			// onto a single buffered slot).
		case <-s.shutdownChan:
			// Server is shutting down. Mark this pending instance stopped
			// and exit; the defer will run the rest of cleanup.
			instance.mu.Lock()
			if instance.Status == "pending" {
				instance.Status = "stopped"
				instance.StopReason = "server_shutdown"
				instance.FinishedAt = time.Now().Format(time.RFC3339)
			}
			instance.mu.Unlock()
			return
		}
	}

	// Instance got a slot — mark that the scan ran for full cleanup
	ranScan = true

	s.broadcastDashboard(WSEvent{Type: "instance_updated", Content: instanceID})

	// ── PRE-SESSION CLEANUP ──
	// IMPORTANT: This runs AFTER the queue wait. Do not clear the queue file
	// before the refreshed state is written; resumed scans rely on it if the
	// process exits during admission/startup.
	req.InstanceID = instanceID // thread instance ID to all target handlers
	s.running.Store(true)
	s.stopReq.Store(false) // clear global stop so this scan isn't immediately aborted
	if req.DiscordWebhook != "" {
		s.discordWebhook = req.DiscordWebhook
	}

	if req.IsResume {
		log.Printf("[AUTO-RESUME] Skipping state reset — preserving vulns, notes, and recon files from previous session")
		// NOTE: Do NOT call terminal.KillAllProcesses() here — it kills ALL
		// processes globally, which would destroy a running instance's tools.
		// Per-context cleanup handles process termination on session boundaries.
	} else {
		// Fresh scan — only clean per-instance state, NOT global state.
		// Global resets (reporting.ResetVulnerabilities, notes.ResetNotes,
		// terminal.KillAllProcesses) would destroy another queued instance's
		// methodology workflow. Per-context resets happen in executeScanSession.
		func() {
			defer logRecover("multiScan.cleanTmpSubdomainFiles")
			cleanTmpSubdomainFiles()
		}()
	}
	totalTargets := len(req.Targets)

	// Save queue state for persistence
	s.saveQueueState(0, req)
	if req.ResumeQueueStatePath != "" && filepath.Clean(req.ResumeQueueStatePath) != filepath.Clean(s.queueStatePathForInstance(instanceID)) {
		s.clearQueueStatePath(req.ResumeQueueStatePath)
	}

	s.broadcastToInstance(instanceID, WSEvent{
		Type:         "queue_started",
		Content:      fmt.Sprintf("Starting scan queue: %d target(s)", totalTargets),
		TotalTargets: totalTargets,
		CurrentPhase: firstSelectedPhase(req.Phases),
	})

	// Discord: scan started
	s.sendDiscord(0x00ff88, "🚀 Scan Started", fmt.Sprintf("**Targets:** %s\n**Mode:** %s\n**Total:** %d target(s)", strings.Join(req.Targets, ", "), req.ScanMode, totalTargets))

	// Multi-channel notification: scan started
	s.dispatchNotification(NotifyMessage{
		Event:     NotifyScanStart,
		Timestamp: time.Now().Format(time.RFC3339),
		ScanID:    instanceIDs[0],
		Target:    strings.Join(req.Targets, ", "),
		Title:     "Scan Started",
		Body:      fmt.Sprintf("Targets: %s | Mode: %s | Total: %d", strings.Join(req.Targets, ", "), req.ScanMode, totalTargets),
		Color:     0x00ff88,
	})

	interruptedQueue := false
	for i, target := range req.Targets {
		// Check both global stop and per-instance stop
		instance.mu.RLock()
		instStatus := instance.Status
		instance.mu.RUnlock()
		if s.stopReq.Load() || instStatus == "stopped" || instStatus == "paused" {
			interruptedQueue = true
			if instStatus == "paused" {
				s.broadcastToInstance(instanceID, WSEvent{Type: "paused", Content: "Scan queue paused"})
			} else {
				s.broadcastToInstance(instanceID, WSEvent{Type: "stopped", Content: "Scan queue stopped by user"})
			}
			break
		}

		// Update queue state after each target
		s.saveQueueState(i, req)

		// No per-target timeout — let scans run indefinitely; user uses stop button
		ctx, cancel := context.WithCancel(context.Background())
		s.mu.Lock()
		s.cancelScan = cancel
		s.mu.Unlock()

		// Store cancel on the instance so per-instance stop can cancel the scan context
		instance.mu.Lock()
		instance.cancel = cancel
		instance.mu.Unlock()

		switch req.ScanMode {
		case "wildcard":
			// Each target gets full wildcard treatment: Phase 1 subdomain discovery + Phase 2 per-subdomain scan.
			// This applies whether the user provides 1 or 300+ root domains.
			s.runWildcardTarget(ctx, scanCfg, req, target, i, totalTargets)
		case "dast":
			s.runDASTTarget(ctx, scanCfg, req, target, i, totalTargets)
		default:
			s.runSingleTarget(ctx, scanCfg, req, target, i, totalTargets)
		}

		instance.mu.RLock()
		instStatusAfterTarget := instance.Status
		instance.mu.RUnlock()
		if shouldAdvanceQueueAfterTarget(s.stopReq.Load(), instStatusAfterTarget) {
			s.saveQueueState(i+1, req)
		} else {
			interruptedQueue = true
		}

		cancel() // always cancel context after target is done
	}

	if interruptedQueue {
		log.Printf("[INFO] runMultiScan queue interrupted before completion")
		return
	}

	// Discord: scan finished — use instance's accumulated vuln count
	// (don't read from inst.sctx.ID — it may point to a cleaned-up session context)
	vulnCount := 0
	s.instancesMu.RLock()
	if inst, ok := s.instances[instanceID]; ok {
		inst.mu.RLock()
		vulnCount = inst.VulnCount
		inst.mu.RUnlock()
	}
	s.instancesMu.RUnlock()
	if vulnCount > 0 {
		desc := fmt.Sprintf("**Targets:** %d completed\n**Vulnerabilities:** %d found\n**Completed at:** %s", totalTargets, vulnCount, time.Now().Format("15:04:05 MST"))
		s.sendDiscord(0x3b82f6, "✅ Scan Finished - Vulnerabilities Found", desc)
	} else {
		s.sendDiscord(0x3b82f6, "✅ Scan Finished", fmt.Sprintf("**Targets:** %d completed\n**Vulnerabilities:** 0 found\n**Completed at:** %s", totalTargets, time.Now().Format("15:04:05 MST")))
	}

	// Multi-channel notification: scan finished
	finishMsg := NotifyMessage{
		Event:     NotifyScanFinish,
		Timestamp: time.Now().Format(time.RFC3339),
		ScanID:    instanceID,
		Title:     "Scan Finished",
		Body:      fmt.Sprintf("Targets: %d completed | Vulnerabilities: %d found", totalTargets, vulnCount),
		Color:     0x3b82f6,
	}
	s.dispatchNotification(finishMsg)

	log.Printf("[INFO] runMultiScan main body complete")
}

// ────────────────────────────────────────────────────────
// Mode-specific target handlers
// ────────────────────────────────────────────────────────

func (s *Server) runSingleTarget(_ context.Context, scanCfg *config.Config, req ScanRequest, target string, idx, total int) {
	scanDir, resumed := s.scanDirForResume(req, target)
	s.saveQueueState(idx, req, queueProgress{
		ActiveTarget:  target,
		ActiveScanDir: scanDir,
		ActiveScanID:  filepath.Base(scanDir),
	})

	instruction := "This is a SINGLE TARGET scan. Do NOT enumerate subdomains or perform wildcard discovery. Only test the exact target URL provided. Focus on the main domain/IP only. " + req.Instruction
	if resumed {
		instruction += " This is an AUTO-RESUMED scan. Before doing new work, read existing notes and files in the current workspace, then continue from the last saved evidence instead of starting discovery from scratch."
	}

	// Inject phase filter if the user selected specific phases
	instruction += buildPhaseFilterInstruction(req.Phases)
	instruction += buildActivityPolicyInstruction(req.ReconMode, req.ScanIntensity)

	s.broadcastToInstance(req.InstanceID, WSEvent{
		Type:         "target_started",
		Content:      fmt.Sprintf("Scanning target %d/%d: %s", idx+1, total, target),
		Target:       target,
		AgentID:      filepath.Base(scanDir),
		TargetIndex:  idx + 1,
		TotalTargets: total,
		CurrentPhase: firstSelectedPhase(req.Phases),
	})

	sess := &scanSession{
		id:              filepath.Base(scanDir),
		target:          target,
		scanDir:         scanDir,
		cfg:             scanCfg,
		server:          s,
		instruction:     buildAutonomousInstruction(target, instruction),
		name:            req.Name,
		userInstruction: req.Instruction,
		severityFilter:  req.SeverityFilter,
		discordWebhook:  req.DiscordWebhook,
		discoveryMode:   false,
		genReport:       true,
		resetState:      !resumed,
		instanceID:      req.InstanceID,
		scanMode:        "single",
		companyName:     req.CompanyName,
		logoPath:        req.LogoPath,
		phases:          req.Phases,
		reconMode:       req.ReconMode,
		scanIntensity:   req.ScanIntensity,
		llmClient:       s.scanLLMClientForRequest(req, scanCfg),
	}
	s.executeScanSession(sess)
	if s.instanceInterrupted(req.InstanceID) {
		return
	}

	s.broadcastToInstance(req.InstanceID, WSEvent{
		Type:         "target_completed",
		Content:      fmt.Sprintf("Target %d/%d completed: %s", idx+1, total, target),
		Target:       target,
		TargetIndex:  idx + 1,
		TotalTargets: total,
	})
}

// runDASTTarget handles a DAST mode scan for one target URL.
func (s *Server) runDASTTarget(_ context.Context, scanCfg *config.Config, req ScanRequest, target string, idx, total int) {
	scanDir, resumed := s.scanDirForResume(req, target)
	s.saveQueueState(idx, req, queueProgress{
		ActiveTarget:  target,
		ActiveScanDir: scanDir,
		ActiveScanID:  filepath.Base(scanDir),
	})

	dastInstruction := buildDASTInstruction(target)
	if req.Instruction != "" {
		dastInstruction += "\n\n" + req.Instruction
	}
	if resumed {
		dastInstruction += "\n\n## AUTO-RESUME\nRead existing notes and files in the current workspace first, then continue from the last saved evidence instead of starting from scratch."
	}
	dastInstruction += buildPhaseFilterInstruction(req.Phases)
	dastInstruction += buildActivityPolicyInstruction(req.ReconMode, req.ScanIntensity)

	s.broadcastToInstance(req.InstanceID, WSEvent{
		Type:         "target_started",
		Content:      fmt.Sprintf("[DAST] Scanning URL: %s", target),
		Target:       target,
		AgentID:      filepath.Base(scanDir),
		TargetIndex:  idx + 1,
		TotalTargets: total,
		CurrentPhase: firstSelectedPhase(req.Phases),
	})

	sess := &scanSession{
		id:              filepath.Base(scanDir),
		target:          target,
		scanDir:         scanDir,
		cfg:             scanCfg,
		server:          s,
		instruction:     dastInstruction,
		name:            req.Name,
		userInstruction: req.Instruction,
		severityFilter:  req.SeverityFilter,
		discordWebhook:  req.DiscordWebhook,
		discoveryMode:   false,
		genReport:       true,
		resetState:      !resumed,
		instanceID:      req.InstanceID,
		scanMode:        "dast",
		companyName:     req.CompanyName,
		logoPath:        req.LogoPath,
		phases:          req.Phases,
		reconMode:       req.ReconMode,
		scanIntensity:   req.ScanIntensity,
		llmClient:       s.scanLLMClientForRequest(req, scanCfg),
	}
	s.executeScanSession(sess)
	if s.instanceInterrupted(req.InstanceID) {
		return
	}

	s.broadcastToInstance(req.InstanceID, WSEvent{
		Type:         "target_completed",
		Content:      fmt.Sprintf("[DAST] Completed: %s", target),
		Target:       target,
		TargetIndex:  idx + 1,
		TotalTargets: total,
	})
}

// runWildcardTarget handles wildcard mode: Phase 1 subdomain discovery, then Phase 2 per-subdomain scanning.
func (s *Server) runWildcardTarget(_ context.Context, scanCfg *config.Config, req ScanRequest, target string, idx, total int) {
	// ── Stable parent reporting context for vuln accumulation ──
	// All subdomain sessions merge their vulns into this context.
	// It persists across the entire wildcard scan and is cleaned up at the end.
	parentReportingCtxID := fmt.Sprintf("wc-%s-%s", req.InstanceID, sanitizeTarget(target))
	reporting.ResetVulnerabilitiesForContext(parentReportingCtxID) // start clean
	defer func() {
		// Final cleanup of the parent reporting context
		reporting.CleanupContext(parentReportingCtxID)
		log.Printf("[wildcard] Cleaned up parent reporting context: %s", parentReportingCtxID)
	}()

	// ── PHASE 1: Subdomain Discovery ──
	scanDir, resumed := s.scanDirForResume(req, target)
	subdomains := append([]string(nil), req.ResumeSubdomains...)
	resumeFromSubIndex := 0
	var parentRecord *ScanRecord
	if resumed && req.ResumeDiscoveryDone {
		resumeFromSubIndex = req.ResumeSubIndex
		if len(subdomains) == 0 {
			if rec, ok := loadScanRecordFromDir(scanDir); ok {
				parentRecord = rec
				subdomains = subdomainTargetsFromRecord(rec)
			}
		}
		if len(subdomains) == 0 {
			subdomains = s.collectSubdomains(scanDir, target, "")
		}
		log.Printf("[AUTO-RESUME] Resuming wildcard scan for %s at subdomain index %d/%d (scanDir=%s)", target, resumeFromSubIndex, len(subdomains), scanDir)
		s.broadcastToInstance(req.InstanceID, WSEvent{
			Type:           "target_started",
			Content:        fmt.Sprintf("[AUTO-RESUME] Resuming wildcard scan for %s at subdomain %d/%d", target, minInt(resumeFromSubIndex+1, len(subdomains)), len(subdomains)),
			Target:         target,
			AgentID:        filepath.Base(scanDir),
			TargetIndex:    idx + 1,
			TotalTargets:   total,
			SubTargetTotal: len(subdomains),
			ParentTarget:   target,
			CurrentPhase:   firstSelectedPhase(req.Phases),
		})
	} else {
		s.saveQueueState(idx, req, queueProgress{
			ActiveTarget:  target,
			ActiveScanDir: scanDir,
			ActiveScanID:  filepath.Base(scanDir),
		})

		discoveryRatePolicy := agent.EffectiveRequestRatePolicy(scanCfg, req.Instruction)
		discoveryInstruction := buildDiscoveryInstruction(target, req.ReconMode, discoveryRatePolicy)
		if req.Instruction != "" {
			discoveryInstruction += "\n\n" + req.Instruction
		}
		discoveryInstruction += buildActivityPolicyInstruction(req.ReconMode, req.ScanIntensity)

		s.broadcastToInstance(req.InstanceID, WSEvent{
			Type:         "target_started",
			Content:      fmt.Sprintf("[PHASE 1] Discovering subdomains for: %s", target),
			Target:       target,
			AgentID:      filepath.Base(scanDir),
			TargetIndex:  idx + 1,
			TotalTargets: total,
			CurrentPhase: 1,
		})

		// Save the discovery session's context ID so we can read notes after cleanup.
		// skipNotesCleanup=true prevents cleanup() from deleting the notes store,
		// keeping them available for collectSubdomains' Layer 3 (notes fallback).
		discoverySess := &scanSession{
			id:               filepath.Base(scanDir),
			target:           target,
			scanDir:          scanDir,
			cfg:              scanCfg,
			server:           s,
			instruction:      discoveryInstruction,
			name:             req.Name,
			userInstruction:  req.Instruction,
			severityFilter:   req.SeverityFilter,
			discordWebhook:   req.DiscordWebhook,
			discoveryMode:    true,
			genReport:        false,
			resetState:       true,
			instanceID:       req.InstanceID,
			scanMode:         "wildcard",
			skipNotesCleanup: true, // preserve notes for subdomain collection
			companyName:      req.CompanyName,
			logoPath:         req.LogoPath,
			phases:           req.Phases,
			reconMode:        req.ReconMode,
			scanIntensity:    req.ScanIntensity,
			llmClient:        s.scanLLMClientForRequest(req, scanCfg),
		}
		s.executeScanSession(discoverySess)
		if s.instanceInterrupted(req.InstanceID) {
			return
		}
		parentRecord = discoverySess.record

		// Capture the discovery session's context ID for notes lookup.
		// The sctx was set during executeScanSession and its notes were preserved.
		discoveryCtxID := ""
		if discoverySess.sctx != nil {
			discoveryCtxID = discoverySess.sctx.ID
		}

		// Read discovered subdomains — use discovery context ID for notes fallback
		subdomains = s.collectSubdomains(scanDir, target, discoveryCtxID)

		// Now clean up the discovery notes (deferred from skipNotesCleanup)
		if discoveryCtxID != "" {
			notes.CleanupContext(discoveryCtxID)
			log.Printf("[wildcard] Cleaned up discovery notes context: %s", discoveryCtxID)
		}
	}

	log.Printf("[INFO] Total subdomains found for %s: %d", target, len(subdomains))

	// Fallback: if discovery found 0 subdomains, scan the root domain itself
	if len(subdomains) == 0 {
		log.Printf("[INFO] No subdomains discovered for %s — falling back to root domain scan", target)
		subdomains = []string{target}
		s.broadcastToInstance(req.InstanceID, WSEvent{
			Type:         "target_completed",
			Content:      fmt.Sprintf("[PHASE 1] Discovery complete: found 0 subdomains. Falling back to root domain scan of %s.", target),
			Target:       target,
			TargetIndex:  idx + 1,
			TotalTargets: total,
		})
	} else {
		s.broadcastToInstance(req.InstanceID, WSEvent{
			Type:         "target_completed",
			Content:      fmt.Sprintf("[PHASE 1] Discovery complete: found %d subdomains. Now scanning each individually.", len(subdomains)),
			Target:       target,
			TargetIndex:  idx + 1,
			TotalTargets: total,
		})
	}
	pendingSubScans := make([]SubScanSummary, 0, len(subdomains))
	resumeFromSubIndex = clampInt(resumeFromSubIndex, 0, len(subdomains))
	for i, subdomain := range subdomains {
		status := "pending"
		if i < resumeFromSubIndex {
			status = "finished"
		}
		pendingSubScans = append(pendingSubScans, SubScanSummary{
			Target: subdomain,
			Status: status,
		})
	}
	if parentRecord == nil {
		rec, ok := loadScanRecordFromDir(scanDir)
		if !ok {
			log.Printf("[WARN] Failed to load scan record from %s", scanDir)
		}
		parentRecord = rec
	}
	if parentRecord != nil {
		parentRecord.SubScans = pendingSubScans
		parentRecord.SubScanTotal = len(subdomains)
		parentRecord.SubScanCompleted = resumeFromSubIndex
		parentRecord.SubScanRunning = 0
		parentRecord.SubScanRemaining = len(subdomains) - resumeFromSubIndex
		parentRecord.Status = "running"
		s.saveScanRecordTo(parentRecord, scanDir)
	}
	s.saveQueueState(idx, req, queueProgress{
		ActiveTarget:          target,
		ActiveScanDir:         scanDir,
		ActiveScanID:          filepath.Base(scanDir),
		WildcardDiscoveryDone: true,
		WildcardSubdomains:    subdomains,
		WildcardSubIndex:      resumeFromSubIndex,
	})
	s.broadcastToInstance(req.InstanceID, WSEvent{
		Type:           "subdomains_discovered",
		Content:        fmt.Sprintf("Discovered %d subdomains for %s", len(subdomains), target),
		Target:         target,
		Output:         strings.Join(subdomains, "\n"),
		TargetIndex:    idx + 1,
		TotalTargets:   total,
		SubTargetTotal: len(subdomains),
		ParentTarget:   target,
		CurrentPhase:   firstSelectedPhase(req.Phases),
	})

	// subScanMu protects parentRecord during concurrent subdomain scans.
	var subScanMu sync.Mutex

	// updateSubScanStatus sets a single subdomain's status in the parent
	// record and recalculates aggregate counts. Thread-safe.
	updateSubScanStatus := func(subIndex int, status, subScanDirPath string) {
		subScanMu.Lock()
		defer subScanMu.Unlock()
		if parentRecord == nil {
			rec, ok := loadScanRecordFromDir(scanDir)
			if !ok {
				log.Printf("[WARN] updateSubScanStatus: failed to load scan record from %s", scanDir)
				return
			}
			parentRecord = rec
		}
		if subIndex < 0 || subIndex >= len(parentRecord.SubScans) {
			return
		}
		parentRecord.SubScans[subIndex].Target = subdomains[subIndex]
		parentRecord.SubScans[subIndex].Status = status
		switch status {
		case "running":
			if subScanDirPath != "" {
				parentRecord.SubScans[subIndex].ID = filepath.Base(subScanDirPath)
			}
			if parentRecord.SubScans[subIndex].StartedAt == "" {
				parentRecord.SubScans[subIndex].StartedAt = time.Now().Format(time.RFC3339)
			}
		case "finished":
			parentRecord.SubScans[subIndex].FinishedAt = time.Now().Format(time.RFC3339)
		}
		// Recount aggregates across all subscans
		completed, running := 0, 0
		for _, child := range parentRecord.SubScans {
			switch child.Status {
			case "finished":
				completed++
			case "running":
				running++
			}
		}
		parentRecord.SubScanCompleted = completed
		parentRecord.SubScanRunning = running
		parentRecord.SubScanRemaining = len(subdomains) - completed - running
		parentRecord.Status = "running"
		s.saveScanRecordTo(parentRecord, scanDir)
		// Persist queue state with the highest-processed sub index
		nextSubIndex := completed + running
		if nextSubIndex > len(subdomains) {
			nextSubIndex = len(subdomains)
		}
		s.saveQueueState(idx, req, queueProgress{
			ActiveTarget:          target,
			ActiveScanDir:         scanDir,
			ActiveScanID:          filepath.Base(scanDir),
			WildcardDiscoveryDone: true,
			WildcardSubdomains:    subdomains,
			WildcardSubIndex:      nextSubIndex,
		})
	}

	// ── PHASE 2: Scan subdomains with bounded concurrency ──
	var wildcardStopped atomic.Bool

	concurrency := maxConcurrentSubdomains
	if remaining := len(subdomains) - resumeFromSubIndex; remaining < concurrency {
		concurrency = remaining
	}
	if concurrency < 1 {
		concurrency = 1
	}

	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for j := resumeFromSubIndex; j < len(subdomains); j++ {
		if wildcardStopped.Load() || s.stopReq.Load() || s.instanceInterrupted(req.InstanceID) {
			log.Printf("[INFO] Subdomain loop stopped by user at %d/%d for %s", j+1, len(subdomains), target)
			s.broadcastToInstance(req.InstanceID, WSEvent{Type: "stopped", Content: "Scan queue stopped by user"})
			wildcardStopped.Store(true)
			break
		}

		// Acquire a concurrency slot
		sem <- struct{}{}
		wg.Add(1)

		go func(j int, subdomain string) {
			defer wg.Done()
			defer func() { <-sem }() // release slot

			// Panic recovery per subdomain
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[PANIC] Subdomain %d/%d crashed (%s): %v — skipping to next\n%s", j+1, len(subdomains), subdomain, r, debug.Stack())
					s.broadcastToInstance(req.InstanceID, WSEvent{Type: "error", Content: fmt.Sprintf("⚠️ Subdomain %s crashed: %v — skipping", subdomain, r)})
					// Mark as finished (skipped) so progress counts are correct
					updateSubScanStatus(j, "finished", "")
				}
			}()

			// Re-check stop after acquiring slot (may have waited in sem)
			if wildcardStopped.Load() || s.stopReq.Load() || s.instanceInterrupted(req.InstanceID) {
				return
			}

			subScanDir, subResumed := s.scanDirForWildcardSubdomainResume(req, subdomain, j)
			if subResumed {
				log.Printf("[AUTO-RESUME] Reusing interrupted subdomain scan dir for %s: %s", subdomain, subScanDir)
			}
			log.Printf("[INFO] Starting subdomain %d/%d: %s (parent: %s)", j+1, len(subdomains), subdomain, target)
			updateSubScanStatus(j, "running", subScanDir)

			scanInstruction := buildSubdomainScanInstruction(subdomain, target, req.Instruction)
			if subResumed {
				scanInstruction += "\n\n## AUTO-RESUME\nRead existing notes and files in the current workspace first, then continue this subdomain scan from the last saved evidence instead of starting from scratch."
			}
			scanInstruction += buildPhaseFilterInstruction(req.Phases)
			scanInstruction += buildActivityPolicyInstruction(req.ReconMode, req.ScanIntensity)

			s.broadcastToInstance(req.InstanceID, WSEvent{
				Type:           "target_started",
				Content:        fmt.Sprintf("[PHASE 2] Scanning subdomain %d/%d: %s", j+1, len(subdomains), subdomain),
				Target:         subdomain,
				AgentID:        filepath.Base(subScanDir),
				TargetIndex:    idx + 1,
				TotalTargets:   total,
				SubTargetIndex: j + 1,
				SubTargetTotal: len(subdomains),
				ParentTarget:   target,
				CurrentPhase:   firstSelectedPhase(req.Phases),
			})

			// Track vulns BEFORE this subdomain scan using the stable parent context
			vulnCountBefore := len(reporting.GetVulnerabilitiesForContext(parentReportingCtxID))

			subSess := &scanSession{
				id:                   filepath.Base(subScanDir),
				target:               subdomain,
				parentTarget:         target,
				scanDir:              subScanDir,
				cfg:                  scanCfg,
				server:               s,
				instruction:          scanInstruction,
				name:                 req.Name,
				userInstruction:      req.Instruction,
				severityFilter:       req.SeverityFilter,
				discordWebhook:       req.DiscordWebhook,
				discoveryMode:        false,
				genReport:            false,
				resetState:           false, // accumulate vulns across subdomains
				instanceID:           req.InstanceID,
				scanMode:             "wildcard",
				parentReportingCtxID: parentReportingCtxID,
				companyName:          req.CompanyName,
				logoPath:             req.LogoPath,
				phases:               req.Phases,
				reconMode:            req.ReconMode,
				scanIntensity:        req.ScanIntensity,
				llmClient:            s.scanLLMClientForRequest(req, scanCfg),
			}
			s.executeScanSession(subSess)
			if s.instanceInterrupted(req.InstanceID) {
				wildcardStopped.Store(true)
				return
			}

			// Generate PDF for this subdomain if NEW vulnerabilities found
			allVulns := reporting.GetVulnerabilitiesForContext(parentReportingCtxID)
			if vulnCountBefore <= len(allVulns) {
				newVulns := allVulns[vulnCountBefore:]
				if len(newVulns) > 0 {
					subScanRecord := ScanRecord{
						ID:                       filepath.Base(subScanDir),
						InstanceID:               req.InstanceID,
						Name:                     req.Name,
						Target:                   subdomain,
						ParentTarget:             target,
						ScanMode:                 "wildcard",
						Instruction:              req.Instruction,
						SeverityFilter:           append([]string(nil), req.SeverityFilter...),
						DiscordWebhook:           req.DiscordWebhook,
						DiscordWebhookConfigured: req.DiscordWebhook != "" || s.discordWebhook != "",
						ReconMode:                req.ReconMode,
						ScanIntensity:            req.ScanIntensity,
						StartedAt:                time.Now().Format(time.RFC3339),
						Status:                   "finished",
						FinishedAt:               time.Now().Format(time.RFC3339),
						Vulns:                    []VulnSummary{},
						CompanyName:              req.CompanyName,
						LogoPath:                 req.LogoPath,
						Phases:                   append([]int(nil), req.Phases...),
						CurrentPhase:             22,
					}
					for _, v := range newVulns {
						subScanRecord.Vulns = append(subScanRecord.Vulns, vulnToSummary(v))
					}
					reportPath, err := s.generateReportAt(&subScanRecord, subScanDir)
					if err == nil {
						desc := fmt.Sprintf("**Target:** %s\n**Vulnerabilities:** %d found", subdomain, len(newVulns))
						s.sendDiscordWithFile(0x3b82f6, "🔴 Vulnerability Found - Report Ready", desc, reportPath)
					}
				}
			}

			// Mark this subdomain as finished
			updateSubScanStatus(j, "finished", "")

			s.broadcastToInstance(req.InstanceID, WSEvent{
				Type:           "target_completed",
				Content:        fmt.Sprintf("[PHASE 2] Subdomain %d/%d completed: %s", j+1, len(subdomains), subdomain),
				Target:         subdomain,
				TargetIndex:    idx + 1,
				TotalTargets:   total,
				SubTargetIndex: j + 1,
				SubTargetTotal: len(subdomains),
				ParentTarget:   target,
			})
		}(j, subdomains[j])
	}

	// Wait for all in-flight subdomain scans to complete
	wg.Wait()

	// ── Post-loop cleanup ──
	if parentRecord == nil {
		rec, ok := loadScanRecordFromDir(scanDir)
		if !ok {
			log.Printf("[WARN] Failed to reload scan record from %s after subdomain loop", scanDir)
		}
		parentRecord = rec
	}
	if parentRecord != nil {
		if wildcardStopped.Load() || s.stopReq.Load() {
			if status, stopReason := s.instanceRunStatus(req.InstanceID); isInterruptedInstanceStatus(status) {
				parentRecord.Status = status
				parentRecord.StopReason = stopReason
			} else {
				parentRecord.Status = "stopped"
				parentRecord.StopReason = "user_stopped"
			}
		} else {
			// Mark all remaining subdomains as finished
			for i := range parentRecord.SubScans {
				if parentRecord.SubScans[i].Status != "finished" {
					parentRecord.SubScans[i].Status = "finished"
					if parentRecord.SubScans[i].FinishedAt == "" {
						parentRecord.SubScans[i].FinishedAt = time.Now().Format(time.RFC3339)
					}
				}
			}
			parentRecord.SubScanCompleted = len(subdomains)
			parentRecord.SubScanRunning = 0
			parentRecord.SubScanRemaining = 0
			parentRecord.Status = "finished"
		}
		parentRecord.FinishedAt = time.Now().Format(time.RFC3339)
		s.saveScanRecordTo(parentRecord, scanDir)
	}

	log.Printf("[INFO] Wildcard scan complete for %s: scanned %d subdomains", target, len(subdomains))
	logMemStats(fmt.Sprintf("Wildcard scan complete for %s", target))
	debug.FreeOSMemory()
	// Clean up processes before next target — use instance's terminal if available
	s.instancesMu.RLock()
	if inst, ok := s.instances[req.InstanceID]; ok {
		inst.mu.RLock()
		if inst.sctx != nil && inst.sctx.Terminal != nil {
			inst.sctx.Terminal.KillAll()
		} else {
			terminal.KillAllProcesses() // fallback
		}
		inst.mu.RUnlock()
	} else {
		terminal.KillAllProcesses() // fallback
	}
	s.instancesMu.RUnlock()
}


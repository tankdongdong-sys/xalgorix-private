// Package web provides the Xalgorix web UI server.
package web

import (
	"log"
	"os"
	"sort"
	"strings"
	"time"
)

func (s *Server) markDiscordWebhookConfigured(rec *ScanRecord) {
	if rec == nil {
		return
	}
	rec.DiscordWebhookConfigured = rec.DiscordWebhookConfigured ||
		rec.DiscordWebhook != "" ||
		s.discordWebhook != ""
}

func scanRecordFromInstance(inst *ScanInstance) *ScanRecord {
	if inst == nil {
		return nil
	}
	inst.mu.RLock()
	defer inst.mu.RUnlock()

	events := make([]WSEvent, len(inst.events))
	copy(events, inst.events)
	vulns := make([]VulnSummary, len(inst.Vulns))
	copy(vulns, inst.Vulns)
	phases := append([]int(nil), inst.Phases...)
	severityFilter := append([]string(nil), inst.SeverityFilter...)

	return &ScanRecord{
		ID:                       inst.ID,
		InstanceID:               inst.ID,
		Name:                     inst.Name,
		Target:                   inst.Targets,
		ParentTarget:             inst.ParentTarget,
		StartedAt:                inst.StartedAt,
		FinishedAt:               inst.FinishedAt,
		Status:                   inst.Status,
		StopReason:               inst.StopReason,
		ScanMode:                 inst.ScanMode,
		Instruction:              inst.Instruction,
		SeverityFilter:           severityFilter,
		DiscordWebhook:           inst.DiscordWebhook,
		DiscordWebhookConfigured: inst.DiscordWebhook != "",
		ReconMode:                inst.ReconMode,
		ScanIntensity:            inst.ScanIntensity,
		Events:                   events,
		Vulns:                    vulns,
		TotalTokens:              inst.TotalTokens,
		Iterations:               inst.Iterations,
		ToolCalls:                inst.ToolCalls,
		CompanyName:              inst.CompanyName,
		LogoPath:                 inst.LogoPath,
		Phases:                   phases,
		CurrentPhase:             inst.CurrentPhase,
	}
}

func normalizeScanTarget(target string) string {
	target = strings.ToLower(strings.TrimSpace(target))
	target = strings.TrimPrefix(target, "https://")
	target = strings.TrimPrefix(target, "http://")
	target = strings.TrimRight(target, "/")
	return target
}

func isFinishedSubScanStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "finished", "completed", "stopped", "failed":
		return true
	default:
		return false
	}
}

func isCompletedScanStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "finished", "completed":
		return true
	default:
		return false
	}
}

func isTerminalScanStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "finished", "completed", "stopped", "failed":
		return true
	default:
		return false
	}
}

func isUnresolvedSubScanStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "", "pending", "running":
		return true
	default:
		return false
	}
}

func terminalSubScanStatus(parentStatus string) string {
	if strings.EqualFold(strings.TrimSpace(parentStatus), "failed") {
		return "failed"
	}
	return "stopped"
}

func isChildOfScan(parent, child *ScanRecord) bool {
	if parent == nil || child == nil || child.ParentTarget == "" {
		return false
	}
	// Instance-aware matching: when the parent has an InstanceID (all
	// multi-instance scans do), the child must belong to the same
	// instance. Without this gate a new yahoo.com scan would absorb
	// every subdomain record from *previous* yahoo.com scans on disk,
	// instantly showing stale vulns and inflated subdomain counts.
	if parent.InstanceID != "" {
		return child.InstanceID == parent.InstanceID
	}
	// Legacy fallback for scans created before multi-instance mode:
	// match by target name only.
	return normalizeScanTarget(child.ParentTarget) == normalizeScanTarget(parent.Target)
}

func (s *Server) instanceForRecord(rec *ScanRecord) *ScanInstance {
	if rec == nil {
		return nil
	}
	s.instancesMu.RLock()
	defer s.instancesMu.RUnlock()
	if rec.InstanceID != "" {
		if inst := s.instances[rec.InstanceID]; inst != nil {
			return inst
		}
	}
	return s.instances[rec.ID]
}

func (s *Server) applyInstanceSnapshot(rec *ScanRecord, includeEvents bool) {
	inst := s.instanceForRecord(rec)
	if inst == nil {
		return
	}
	snapshot := scanRecordFromInstance(inst)
	if snapshot == nil {
		return
	}
	if rec.InstanceID == "" {
		rec.InstanceID = snapshot.InstanceID
	}
	rec.Status = snapshot.Status
	rec.FinishedAt = snapshot.FinishedAt
	rec.StopReason = snapshot.StopReason
	if snapshot.Iterations > rec.Iterations {
		rec.Iterations = snapshot.Iterations
	}
	if snapshot.ToolCalls > rec.ToolCalls {
		rec.ToolCalls = snapshot.ToolCalls
	}
	if snapshot.TotalTokens > rec.TotalTokens {
		rec.TotalTokens = snapshot.TotalTokens
	}
	for _, vuln := range snapshot.Vulns {
		appendVulnSummaryUnique(&rec.Vulns, vuln)
	}
	if snapshot.CurrentPhase > 0 {
		rec.CurrentPhase = snapshot.CurrentPhase
	}
	if includeEvents && len(snapshot.Events) >= len(rec.Events) {
		rec.Events = snapshot.Events
	}
}

func (s *Server) attachWildcardSubScans(rec *ScanRecord) {
	if rec == nil || rec.ParentTarget != "" {
		return
	}

	children := make(map[string]*SubScanSummary)
	order := []string{}
	add := func(key string, summary SubScanSummary) *SubScanSummary {
		key = normalizeScanTarget(key)
		if key == "" {
			key = normalizeScanTarget(summary.Target)
		}
		if key == "" {
			return nil
		}
		if existing := children[key]; existing != nil {
			if summary.ID != "" {
				existing.ID = summary.ID
			}
			if summary.Target != "" {
				existing.Target = summary.Target
			}
			if summary.StartedAt != "" {
				existing.StartedAt = summary.StartedAt
			}
			if summary.FinishedAt != "" {
				existing.FinishedAt = summary.FinishedAt
			}
			if summary.Status != "" && !(isFinishedSubScanStatus(existing.Status) && strings.EqualFold(summary.Status, "running")) {
				existing.Status = summary.Status
			}
			if summary.VulnCount > 0 {
				existing.VulnCount = summary.VulnCount
			}
			if summary.TotalTokens > 0 {
				existing.TotalTokens = summary.TotalTokens
			}
			return existing
		}
		if summary.Status == "" {
			summary.Status = "running"
		}
		children[key] = &summary
		order = append(order, key)
		return children[key]
	}

	total := 0
	if rec.SubScanTotal > total {
		total = rec.SubScanTotal
	}
	for _, child := range rec.SubScans {
		add(child.Target, child)
	}

	for _, entry := range s.findAllScans() {
		child := entry.rec
		if !isChildOfScan(rec, &child) {
			continue
		}
		for _, vuln := range child.Vulns {
			appendVulnSummaryUnique(&rec.Vulns, vuln)
		}
		add(child.Target, SubScanSummary{
			ID:          child.ID,
			Target:      child.Target,
			StartedAt:   child.StartedAt,
			FinishedAt:  child.FinishedAt,
			Status:      child.Status,
			VulnCount:   len(child.Vulns),
			TotalTokens: child.TotalTokens,
		})
	}

	for _, evt := range rec.Events {
		if evt.SubTargetTotal > total {
			total = evt.SubTargetTotal
		}
		if evt.ParentTarget == "" && evt.SubTargetTotal == 0 {
			continue
		}
		target := strings.TrimSpace(evt.Target)
		if target == "" {
			continue
		}
		status := ""
		startedAt := ""
		finishedAt := ""
		switch evt.Type {
		case "target_started":
			status = "running"
			startedAt = evt.Timestamp
		case "target_completed":
			status = "finished"
			finishedAt = evt.Timestamp
		case "subdomains_discovered":
			for _, line := range strings.Split(evt.Output, "\n") {
				target := strings.TrimSpace(line)
				if target == "" {
					continue
				}
				add(target, SubScanSummary{Target: target, Status: "pending"})
			}
			continue
		default:
			continue
		}
		summary := add(target, SubScanSummary{
			ID:         evt.AgentID,
			Target:     target,
			StartedAt:  startedAt,
			FinishedAt: finishedAt,
			Status:     status,
		})
		_ = summary
	}

	if total < len(children) {
		total = len(children)
	}
	if total == 0 {
		return
	}

	summaries := make([]SubScanSummary, 0, len(order))
	for _, key := range order {
		child := *children[key]
		summaries = append(summaries, child)
	}
	sort.SliceStable(summaries, func(i, j int) bool {
		if summaries[i].StartedAt == "" || summaries[j].StartedAt == "" {
			return summaries[i].Target < summaries[j].Target
		}
		return summaries[i].StartedAt < summaries[j].StartedAt
	})

	danglingActive := false
	if isTerminalScanStatus(rec.Status) {
		fallbackStatus := terminalSubScanStatus(rec.Status)
		finishedAt := rec.FinishedAt
		if finishedAt == "" {
			finishedAt = time.Now().Format(time.RFC3339)
		}
		for i := range summaries {
			if !isUnresolvedSubScanStatus(summaries[i].Status) {
				continue
			}
			danglingActive = true
			summaries[i].Status = fallbackStatus
			if summaries[i].FinishedAt == "" {
				summaries[i].FinishedAt = finishedAt
			}
		}
	}

	completed := 0
	running := 0
	for _, child := range summaries {
		if isFinishedSubScanStatus(child.Status) {
			completed++
		} else if strings.EqualFold(child.Status, "running") {
			running++
		}
	}
	remaining := total - completed - running
	if remaining < 0 {
		remaining = 0
	}
	if isCompletedScanStatus(rec.Status) && (danglingActive || running > 0 || remaining > 0) {
		rec.Status = "stopped"
		if rec.StopReason == "" {
			rec.StopReason = "incomplete_wildcard_subscans"
		}
		if rec.FinishedAt == "" {
			rec.FinishedAt = time.Now().Format(time.RFC3339)
		}
	}
	rec.SubScans = summaries
	rec.SubScanTotal = total
	rec.SubScanCompleted = completed
	rec.SubScanRunning = running
	rec.SubScanRemaining = remaining
}

func finalizeScanRecordForResponse(rec *ScanRecord) {
	if rec == nil {
		return
	}
	if isCompletedScanStatus(rec.Status) && phaseAllowed(rec.Phases, 22) {
		rec.CurrentPhase = 22
	}
}

// rebuildInstancesFromDisk populates s.instances from all saved scan.json files on disk.
// This ensures the dashboard shows historical scans immediately after server restart.
// Skips subdomain scans (those with ParentTarget set) — those are shown under their parent.
// Running scans from a previous server instance are marked as "stopped" since the agent process is gone.
//
// Deduplication: when the same scan was restarted multiple times, multiple disk directories
// share the same InstanceID.  We group by InstanceID (falling back to rec.ID) and only
// keep the entry with the latest StartedAt so the UI shows exactly one entry per scan.
func (s *Server) rebuildInstancesFromDisk() {
	// Phase 1: mark any "running" records as stopped (server crash / restart).
	for _, entry := range s.findAllScans() {
		if entry.rec.Status == "running" {
			stoppedAt := time.Now().Format(time.RFC3339)
			entry.rec.Status = "stopped"
			entry.rec.StopReason = "server_restart"
			entry.rec.FinishedAt = stoppedAt
			s.saveScanRecordTo(&entry.rec, entry.dir)
		}
	}

	// Phase 2: deduplicate by InstanceID (or rec.ID as fallback),
	// keeping only the most recently started entry per group.
	type indexedEntry struct {
		entry scanEntry
		inst  *ScanInstance
	}
	best := make(map[string]indexedEntry)
	for _, entry := range s.findAllScans() {
		if entry.rec.ParentTarget != "" {
			continue
		}
		grpKey := entry.rec.InstanceID
		if grpKey == "" {
			grpKey = entry.rec.ID
		}
		if exist, ok := best[grpKey]; ok {
			if entry.rec.StartedAt > exist.entry.rec.StartedAt {
				best[grpKey] = indexedEntry{entry: entry}
			}
		} else {
			best[grpKey] = indexedEntry{entry: entry}
		}
	}

	// Phase 3: build instance objects for the surviving entries.
	for grpKey, ie := range best {
		entry := ie.entry
		inst := &ScanInstance{
			ID:             entry.rec.ID,
			Name:           entry.rec.Name,
			Targets:        entry.rec.Target,
			ParentTarget:   entry.rec.ParentTarget,
			Status:         entry.rec.Status,
			StartedAt:      entry.rec.StartedAt,
			FinishedAt:     entry.rec.FinishedAt,
			StopReason:     entry.rec.StopReason,
			Iterations:     entry.rec.Iterations,
			ToolCalls:      entry.rec.ToolCalls,
			VulnCount:      len(entry.rec.Vulns),
			TotalTokens:    entry.rec.TotalTokens,
			ScanMode:       entry.rec.ScanMode,
			Instruction:    entry.rec.Instruction,
			SeverityFilter: entry.rec.SeverityFilter,
			Phases:         entry.rec.Phases,
			ReconMode:      entry.rec.ReconMode,
			ScanIntensity:  entry.rec.ScanIntensity,
			CompanyName:    entry.rec.CompanyName,
			LogoPath:       entry.rec.LogoPath,
			DiscordWebhook: entry.rec.DiscordWebhook,
			Vulns:          entry.rec.Vulns,
			CurrentPhase:   entry.rec.CurrentPhase,
			events:         append([]WSEvent(nil), entry.rec.Events...),
		}
		if inst.CurrentPhase == 0 {
			inst.CurrentPhase = firstSelectedPhase(inst.Phases)
		}
		inst.ReconMode = normalizeActivityMode(inst.ReconMode)
		inst.ScanIntensity = normalizeActivityMode(inst.ScanIntensity)
		chatCfg := *s.cfg
		inst.chatCfg = &chatCfg
		s.instances[entry.rec.ID] = inst
		_ = grpKey // used for dedup key only

		// Phase 3a: for terminal instances, clear any residual queue state
		// files so the auto-resume goroutine won't re-launch them.
		if entry.rec.Status == "stopped" || entry.rec.Status == "finished" || entry.rec.Status == "failed" {
			if entry.rec.InstanceID != "" {
				path := s.queueStatePathForInstance(entry.rec.InstanceID)
				if _, statErr := os.Stat(path); statErr == nil {
					log.Printf("[INSTANCE] Clearing stale queue state for terminal instance InstanceID=%s (status=%s)", entry.rec.InstanceID, entry.rec.Status)
					s.clearQueueStatePath(path)
				}
			}
		}
	}
}


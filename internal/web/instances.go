// Package web provides the Xalgorix web UI server.
package web

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"github.com/xalgord/xalgorix/v4/internal/resources"
)

// handleInstances returns all scan instances (running + recent)
func (s *Server) handleInstances(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", contentTypeJSON)
	s.instancesMu.RLock()
	instances := make([]*ScanInstance, 0, len(s.instances))
	for _, inst := range s.instances {
		inst.mu.RLock()
		instances = append(instances, &ScanInstance{
			ID:             inst.ID,
			Name:           inst.Name,
			Targets:        inst.Targets,
			Status:         inst.Status,
			StartedAt:      inst.StartedAt,
			FinishedAt:     inst.FinishedAt,
			Iterations:     inst.Iterations,
			ToolCalls:      inst.ToolCalls,
			VulnCount:      inst.VulnCount,
			TotalTokens:    inst.TotalTokens,
			ScanMode:       inst.ScanMode,
			Instruction:    inst.Instruction,
			SeverityFilter: append([]string(nil), inst.SeverityFilter...),
			Phases:         inst.Phases,
			ReconMode:      inst.ReconMode,
			ScanIntensity:  inst.ScanIntensity,
			CompanyName:    inst.CompanyName,
			LogoPath:       inst.LogoPath,
			CurrentPhase:   inst.CurrentPhase,
		})
		inst.mu.RUnlock()
	}
	s.instancesMu.RUnlock()

	// Sort: running first, then by start time descending
	sort.Slice(instances, func(i, j int) bool {
		if instances[i].Status == "running" && instances[j].Status != "running" {
			return true
		}
		if instances[i].Status != "running" && instances[j].Status == "running" {
			return false
		}
		return instances[i].StartedAt > instances[j].StartedAt
	})

	// Build debug summary for logging
	{
		var ids []string
		for _, inst := range instances {
			ids = append(ids, inst.ID+"/"+inst.Status)
		}
		log.Printf("[INSTANCE] handleInstances returning %d instances: %v", len(instances), ids)
	}

	// Include resource stats so the UI can explain why scans are pending
	stats := resources.GetStats()
	level, _ := resources.CurrentLevel()
	effectiveMax, reason := resources.EffectiveMaxInstances()
	capacity := resources.Capacity()
	response := map[string]any{
		"instances": instances,
		"resources": map[string]any{
			"cpu_cores":                stats.CPUCores,
			"cpu_load_1m":              stats.LoadAvg1m,
			"ram_total_mb":             stats.MemTotalMB,
			"ram_available_mb":         stats.MemAvailableMB,
			"disk_free_mb":             stats.DiskFreeMB,
			"process_rss_mb":           stats.ProcessRSSMB,
			"go_heap_alloc_mb":         stats.GoHeapAllocMB,
			"go_heap_sys_mb":           stats.GoHeapSysMB,
			"goroutines":               stats.Goroutines,
			"level":                    level.String(),
			"reason":                   reason,
			"max_instances":            effectiveMax,
			"manual_max_instances":     resources.MaxInstances(),
			"effective_max_instances":  effectiveMax,
			"active_tool_leases":       capacity.ActiveToolLeases,
			"active_heavy_tool_leases": capacity.ActiveHeavyToolLeases,
			"heavy_tool_slots":         capacity.HeavyToolSlots,
			"light_tool_slots":         capacity.LightToolSlots,
			"tool_mem_limit_mb":        capacity.ToolMemLimitMB,
			"scan_memory_budget_mb":    capacity.ScanMemoryBudgetMB,
			"heavy_tool_cpu_load":      capacity.HeavyToolCPULoad,
			"go_memory_limit_mb":       capacity.GoMemoryLimitMB,
		},
	}
	json.NewEncoder(w).Encode(response)
}

// handleInstanceAction handles GET /api/instances/{instanceID} and
// dispatches instance sub-resource actions that don't have their own
// pattern-registered handler (restart, start, resume, delete, etc.).
//
// With Go 1.22+ routing, stop and trigger have their own method-
// specific patterns; other sub-actions still arrive here because
// mux longest-prefix sends /api/instances/{instanceID}/* paths here.
func (s *Server) handleInstanceAction(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", contentTypeJSON)
	// Go 1.22+ path parameter extraction — falls back to manual
	// parsing for any legacy callers that haven't migrated yet.
	instanceID := r.PathValue("instanceID")
	if instanceID == "" {
		// Legacy path: manual extraction from URL
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/instances/"), "/")
		if len(parts) == 0 || parts[0] == "" {
			http.Error(w, "instance ID required", http.StatusBadRequest)
			return
		}
		instanceID = parts[0]
	}
	if msg := validateInstanceID(instanceID); msg != "" {
		validationError(w, msg)
		return
	}

	// Determine sub-action from remaining path segments
	remainingPath := strings.TrimPrefix(r.URL.Path, "/api/instances/"+instanceID)
	remainingPath = strings.TrimPrefix(remainingPath, "/")
	parts := []string{}
	if remainingPath != "" {
		parts = strings.Split(remainingPath, "/")
	}

	s.instancesMu.RLock()
	inst, ok := s.instances[instanceID]
	s.instancesMu.RUnlock()
	if !ok {
		// Fallback: the client may have sent a disk-based scan record ID
		// (e.g. "zjwglkcs.cloudwasu.cn_66872293") instead of the in-memory
		// instance ID (e.g. "247bdfd9"). Try to resolve via persisted scans.
		dir, rec := s.findScanByID(instanceID)
		if rec != nil {
			// Try the InstanceID first, then the rec.ID as fallback.
			lookupID := rec.InstanceID
			if lookupID == "" {
				lookupID = rec.ID
			}
			s.instancesMu.RLock()
			inst, ok = s.instances[lookupID]
			s.instancesMu.RUnlock()
			if !ok {
				// No live instance — handle actions that work from disk-only state.
				log.Printf("[INSTANCE] %s %s → DISK_ONLY path (id=%s, recID=%s, recInstanceID=%s)",
					r.Method, r.URL.Path, instanceID, rec.ID, rec.InstanceID)
				s.handleInstanceActionFromDisk(w, r, instanceID, rec, dir, parts)
				return
			}
			log.Printf("[INSTANCE] %s %s → DISK→MEMORY lookup (id=%s→lookupID=%s, recID=%s, recInstanceID=%s)",
				r.Method, r.URL.Path, instanceID, lookupID, rec.ID, rec.InstanceID)
			instanceID = lookupID
		} else {
			http.Error(w, "instance not found", http.StatusNotFound)
			return
		}
	} else {
		log.Printf("[INSTANCE] %s %s → IN_MEMORY (instanceID=%s, status=%s)",
			r.Method, r.URL.Path, instanceID, inst.Status)
	}

	// GET /api/instances/{id} — return instance details
	if r.Method == http.MethodGet && (len(parts) == 0 || parts[0] == "") {
		inst.mu.RLock()
		json.NewEncoder(w).Encode(inst)
		inst.mu.RUnlock()
		return
	}

	// POST /api/instances/{id}/stop — stop specific instance
	if len(parts) >= 1 && parts[0] == "stop" && r.Method == http.MethodPost {
		inst.mu.Lock()
		// Queued scans are stoppable too, even before they acquire resources.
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

		// Broadcast stop to clients watching this instance
		s.broadcastToInstance(instanceID, WSEvent{Type: "stopped", Content: "Instance stopped by user"})
		// Broadcast update to dashboard clients
		s.broadcastDashboard(WSEvent{Type: "instance_updated", Content: instanceID})

		json.NewEncoder(w).Encode(map[string]string{"status": "stopped", "instance_id": instanceID})
		return
	}

	// POST /api/instances/{id}/restart — restart scan with same config
	if len(parts) >= 1 && parts[0] == "restart" && r.Method == http.MethodPost {
		// Avoid creating a duplicate scan against the same targets while this
		// instance is still active.
		inst.mu.RLock()
		currentStatus := inst.Status
		inst.mu.RUnlock()
		if currentStatus == "running" || currentStatus == "pending" {
			w.Header().Set("Content-Type", contentTypeJSON)
			w.WriteHeader(http.StatusConflict)
			json.NewEncoder(w).Encode(map[string]string{
				"error": "cannot restart: instance is still " + currentStatus,
			})
			return
		}

		inst.mu.RLock()
		targets := strings.Split(inst.Targets, ", ")
		instruction := inst.Instruction
		scanMode := inst.ScanMode
		severityFilter := inst.SeverityFilter
		discordWebhook := inst.DiscordWebhook
		phases := inst.Phases
		reconMode := inst.ReconMode
		scanIntensity := inst.ScanIntensity
		companyName := inst.CompanyName
		logoPath := inst.LogoPath
		instName := inst.Name
		inst.mu.RUnlock()

		// Mark old instance state clean before re-launching so the same
		// instanceID is reused by runMultiScan. This keeps the UI from
		// showing duplicate entries.
		inst.mu.Lock()
		inst.Status = "stopped"
		inst.StopReason = "user_restarted"
		inst.FinishedAt = time.Now().Format(time.RFC3339Nano)
		if inst.cancel != nil {
			inst.cancel()
		}
		if inst.agent != nil {
			inst.agent.Stop()
		}
		inst.mu.Unlock()

		// Clear any stale queue state so the restart begins fresh
		s.clearQueueState(instanceID)

		// Clear global stop flag so the restarted scan isn't immediately aborted
		// by the queue wait loop checking stopReq.
		s.stopReq.Store(false)

		// Build a new ScanRequest from stored config
		req := ScanRequest{
			Targets:        targets,
			Instruction:    instruction,
			ScanMode:       scanMode,
			SeverityFilter: severityFilter,
			DiscordWebhook: discordWebhook,
			Name:           instName,
			Phases:         phases,
			ReconMode:      reconMode,
			ScanIntensity:  scanIntensity,
			CompanyName:    companyName,
			LogoPath:       logoPath,
		}

		scanCfg := *s.cfg // shallow copy
		log.Printf("[INSTANCE] restart handler: reusing instanceID=%s (old status was %s, now stopped), targets=%v",
			instanceID, currentStatus, targets)
		go s.runMultiScan(req, &scanCfg, instanceID)

		s.broadcastDashboard(WSEvent{Type: "instance_updated", Content: instanceID})
		json.NewEncoder(w).Encode(map[string]string{"status": "restarted", "instance_id": instanceID})
		return
	}

	// POST /api/instances/{id}/start — start a saved scan, or start a new
	// run from an existing finished/stopped/failed scan's saved config.
	if len(parts) >= 1 && parts[0] == "start" && r.Method == http.MethodPost {
		inst.mu.RLock()
		currentStatus := strings.ToLower(strings.TrimSpace(inst.Status))
		inst.mu.RUnlock()
		if !canStartInstanceStatus(currentStatus) {
			w.WriteHeader(http.StatusConflict)
			json.NewEncoder(w).Encode(map[string]string{
				"error": "cannot start: instance is " + currentStatus,
			})
			return
		}

		inst.mu.RLock()
		targets := strings.Split(inst.Targets, ", ")
		req := ScanRequest{
			Targets:        targets,
			Instruction:    inst.Instruction,
			ScanMode:       inst.ScanMode,
			SeverityFilter: inst.SeverityFilter,
			DiscordWebhook: inst.DiscordWebhook,
			Name:           inst.Name,
			Phases:         inst.Phases,
			ReconMode:      inst.ReconMode,
			ScanIntensity:  inst.ScanIntensity,
			CompanyName:    inst.CompanyName,
			LogoPath:       inst.LogoPath,
		}
		inst.mu.RUnlock()

		if currentStatus == "saved" {
			// Remove the saved placeholder — runMultiScan creates a new
			// pending/running instance. Finished scans are kept so their
			// reports remain available while the new run starts separately.
			s.instancesMu.Lock()
			delete(s.instances, instanceID)
			s.instancesMu.Unlock()

			savedDir := filepath.Join(s.dataDir, "_saved", instanceID)
			os.RemoveAll(savedDir)
		}

		s.stopReq.Store(false)
		scanCfg := *s.cfg

		// For saved instances a fresh ID is generated (the placeholder is
		// already deleted above).  For stopped/failed/finished we reuse the
		// existing instanceID so the UI does not show a duplicate entry.
		startID := instanceID
		if currentStatus == "saved" {
			startID = randomSlug()
		}
		go s.runMultiScan(req, &scanCfg, startID)

		s.broadcastDashboard(WSEvent{Type: "instance_updated", Content: instanceID})
		json.NewEncoder(w).Encode(map[string]string{"status": "started", "instance_id": startID})
		return
	}

	// POST /api/instances/{id}/pause — gracefully pause a running scan
	if len(parts) >= 1 && parts[0] == "pause" && r.Method == http.MethodPost {
		inst.mu.Lock()
		if inst.Status != "running" {
			inst.mu.Unlock()
			w.WriteHeader(http.StatusConflict)
			json.NewEncoder(w).Encode(map[string]string{
				"error": "cannot pause: instance is " + inst.Status,
			})
			return
		}
		inst.Status = "paused"
		inst.StopReason = "user_paused"
		if inst.cancel != nil {
			inst.cancel()
		}
		if inst.agent != nil {
			inst.agent.Stop()
		}
		inst.mu.Unlock()

		s.broadcastToInstance(instanceID, WSEvent{Type: "paused", Content: "Scan paused by user"})
		s.broadcastDashboard(WSEvent{Type: "instance_updated", Content: instanceID})
		json.NewEncoder(w).Encode(map[string]string{"status": "paused", "instance_id": instanceID})
		return
	}

	// POST /api/instances/{id}/resume — resume a paused scan
	if len(parts) >= 1 && parts[0] == "resume" && r.Method == http.MethodPost {
		inst.mu.RLock()
		currentStatus := inst.Status
		inst.mu.RUnlock()
		if currentStatus != "paused" {
			w.WriteHeader(http.StatusConflict)
			json.NewEncoder(w).Encode(map[string]string{
				"error": "cannot resume: instance is " + currentStatus + ", expected paused",
			})
			return
		}

		req, ok, reason := s.scanRequestForPausedInstance(instanceID, inst)
		if !ok {
			w.WriteHeader(http.StatusConflict)
			json.NewEncoder(w).Encode(map[string]string{
				"error": "cannot resume: " + reason,
			})
			return
		}

		// Update the existing instance to pending — runMultiScan will reuse
		// the same instanceID and overwrite the map entry, preserving the
		// instance identity in the UI list.
		inst.mu.Lock()
		inst.Status = "pending"
		inst.StopReason = ""
		inst.cancel = nil
		inst.agent = nil
		inst.FinishedAt = ""
		inst.mu.Unlock()

		s.stopReq.Store(false)
		scanCfg := *s.cfg
		go s.runMultiScan(req, &scanCfg, instanceID)

		s.broadcastToInstance(instanceID, WSEvent{Type: "resumed", Content: "Scan resumed"})
		s.broadcastDashboard(WSEvent{Type: "instance_updated", Content: instanceID})
		json.NewEncoder(w).Encode(map[string]string{"status": "resumed", "instance_id": instanceID})
		return
	}

	// GET /api/instances/{id}/events — return buffered event history
	if len(parts) >= 1 && parts[0] == "events" && r.Method == http.MethodGet {
		inst.mu.RLock()
		events := make([]WSEvent, len(inst.events))
		copy(events, inst.events)
		inst.mu.RUnlock()
		json.NewEncoder(w).Encode(events)
		return
	}

	http.Error(w, "not found", http.StatusNotFound)
}

// handleInstanceActionFromDisk handles stop/start/restart when there is no
// live in-memory instance (only a persisted scan record on disk). This
// covers the case where the client sends a disk-based scan record ID
// (e.g. "zjwglkcs.cloudwasu.cn_66872293") instead of the instance ID.
func (s *Server) handleInstanceActionFromDisk(w http.ResponseWriter, r *http.Request, originalID string, rec *ScanRecord, scanDir string, parts []string) {
	// GET /api/instances/{id} — return the scan record as instance-like response
	if r.Method == http.MethodGet && (len(parts) == 0 || (len(parts) >= 1 && parts[0] == "")) {
		s.applyInstanceSnapshot(rec, true)
		s.attachWildcardSubScans(rec)
		finalizeScanRecordForResponse(rec)
		s.markDiscordWebhookConfigured(rec)
		json.NewEncoder(w).Encode(rec)
		return
	}
	// GET /api/instances/{id}/events
	if len(parts) >= 1 && parts[0] == "events" && r.Method == http.MethodGet {
		json.NewEncoder(w).Encode([]WSEvent{})
		return
	}

	status := strings.ToLower(strings.TrimSpace(rec.Status))
	scanCfg := *s.cfg

	// POST /api/instances/{id}/stop
	if len(parts) >= 1 && parts[0] == "stop" && r.Method == http.MethodPost {
		if status == "running" || status == "pending" || status == "paused" {
			rec.Status = "stopped"
			rec.StopReason = "user_stopped"
			if rec.FinishedAt == "" {
				rec.FinishedAt = time.Now().Format(time.RFC3339Nano)
			}
			s.saveScanRecordTo(rec, scanDir)
		}
		s.broadcastDashboard(WSEvent{Type: "instance_updated", Content: originalID})
		json.NewEncoder(w).Encode(map[string]string{"status": "stopped", "instance_id": originalID})
		return
	}

	// POST /api/instances/{id}/start — start a new scan from the saved config
	if len(parts) >= 1 && parts[0] == "start" && r.Method == http.MethodPost {
		if !canStartInstanceStatus(status) {
			w.WriteHeader(http.StatusConflict)
			json.NewEncoder(w).Encode(map[string]string{
				"error": "cannot start: instance is " + status,
			})
			return
		}
		targets := strings.Split(rec.Target, ", ")
		req := ScanRequest{
			Targets:        targets,
			Instruction:    rec.Instruction,
			ScanMode:       rec.ScanMode,
			SeverityFilter: rec.SeverityFilter,
			DiscordWebhook: rec.DiscordWebhook,
			Name:           rec.Name,
			Phases:         rec.Phases,
			ReconMode:      rec.ReconMode,
			ScanIntensity:  rec.ScanIntensity,
			CompanyName:    rec.CompanyName,
			LogoPath:       rec.LogoPath,
		}
		s.stopReq.Store(false)
		// Reuse the record's InstanceID (or record ID) so a single entry
		// appears in the UI list.
		startID := rec.InstanceID
		if startID == "" {
			startID = rec.ID
		}
		if startID == "" {
			startID = randomSlug()
		}
		go s.runMultiScan(req, &scanCfg, startID)
		s.broadcastDashboard(WSEvent{Type: "instance_updated", Content: originalID})
		json.NewEncoder(w).Encode(map[string]string{"status": "started", "instance_id": startID})
		return
	}

	// POST /api/instances/{id}/restart — restart scan from saved config
	if len(parts) >= 1 && parts[0] == "restart" && r.Method == http.MethodPost {
		if status == "running" || status == "pending" {
			w.WriteHeader(http.StatusConflict)
			json.NewEncoder(w).Encode(map[string]string{
				"error": "cannot restart: instance is still " + status,
			})
			return
		}
		targets := strings.Split(rec.Target, ", ")
		req := ScanRequest{
			Targets:        targets,
			Instruction:    rec.Instruction,
			ScanMode:       rec.ScanMode,
			SeverityFilter: rec.SeverityFilter,
			DiscordWebhook: rec.DiscordWebhook,
			Name:           rec.Name,
			Phases:         rec.Phases,
			ReconMode:      rec.ReconMode,
			ScanIntensity:  rec.ScanIntensity,
			CompanyName:    rec.CompanyName,
			LogoPath:       rec.LogoPath,
		}
		s.stopReq.Store(false)
		// Reuse the record's InstanceID so the UI does not duplicate.
		restartID := rec.InstanceID
		if restartID == "" {
			restartID = rec.ID
		}
		if restartID == "" {
			restartID = randomSlug()
		}
		go s.runMultiScan(req, &scanCfg, restartID)
		log.Printf("[INSTANCE] restart handler (disk): using restartID=%s (recID=%s, recInstanceID=%s)",
			restartID, rec.ID, rec.InstanceID)
		s.broadcastDashboard(WSEvent{Type: "instance_updated", Content: originalID})
		json.NewEncoder(w).Encode(map[string]string{"status": "restarted", "instance_id": restartID})
		return
	}

	http.Error(w, "not found", http.StatusNotFound)
}

// ────────────────────────────────────────────────────────
// scanSession — self-contained unit for a single scan run
// ────────────────────────────────────────────────────────

// scanSession isolates all per-scan state. Crashes in one session
// cannot corrupt server-level state or leak into subsequent scans.
// handleInstanceStop handles POST /api/instances/{instanceID}/stop.
// This is a dedicated Go 1.22+ method-routed handler that replaces
// the old catch-all dispatch in handleInstanceAction.
func (s *Server) handleInstanceStop(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", contentTypeJSON)
	instanceID := r.PathValue("instanceID")
	if instanceID == "" {
		http.Error(w, "instance ID required", http.StatusBadRequest)
		return
	}

	s.instancesMu.RLock()
	inst, ok := s.instances[instanceID]
	s.instancesMu.RUnlock()

	if !ok {
		// Try disk-based lookup
		dir, rec := s.findScanByID(instanceID)
		if rec != nil {
			lookupID := rec.InstanceID
			if lookupID == "" {
				lookupID = rec.ID
			}
			s.instancesMu.RLock()
			inst, ok = s.instances[lookupID]
			s.instancesMu.RUnlock()
			if ok {
				instanceID = lookupID
			} else {
				// Disk-only: update record
				status := strings.ToLower(strings.TrimSpace(rec.Status))
				if status == "running" || status == "pending" || status == "paused" {
					rec.Status = "stopped"
					rec.StopReason = "user_stopped"
					if rec.FinishedAt == "" {
						rec.FinishedAt = time.Now().Format(time.RFC3339Nano)
					}
					s.saveScanRecordTo(rec, dir)
				}
				s.broadcastDashboard(WSEvent{Type: "instance_updated", Content: instanceID})
				json.NewEncoder(w).Encode(map[string]string{"status": "stopped", "instance_id": instanceID})
				return
			}
		} else {
			http.Error(w, "instance not found", http.StatusNotFound)
			return
		}
	}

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

	s.broadcastToInstance(instanceID, WSEvent{Type: "stopped", Content: "Instance stopped by user"})
	s.broadcastDashboard(WSEvent{Type: "instance_updated", Content: instanceID})
	json.NewEncoder(w).Encode(map[string]string{"status": "stopped", "instance_id": instanceID})
}

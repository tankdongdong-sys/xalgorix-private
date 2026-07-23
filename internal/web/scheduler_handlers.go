// Package web provides the Xalgorix web UI server.
package web

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

// scheduleIDPattern validates schedule IDs to prevent path traversal.
var scheduleIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

// handleSchedules handles GET /api/schedules and POST /api/schedules
func (s *Server) handleSchedules(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", contentTypeJSON)
	if r.Method == http.MethodGet {
		s.schedulesMu.RLock()
		defer s.schedulesMu.RUnlock()
		list := make([]*ScanSchedule, 0, len(s.schedules))
		for _, sch := range s.schedules {
			list = append(list, sch)
		}
		// Sort by Name alphabetically
		sort.Slice(list, func(i, j int) bool {
			return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name)
		})
		json.NewEncoder(w).Encode(list)
		return
	} else if r.Method == http.MethodPost {
		var req ScanSchedule
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if len(req.Targets) == 0 {
			http.Error(w, "targets are required", http.StatusBadRequest)
			return
		}
		if msg := validateTargets(req.Targets, maxTargetsPerSchedule); msg != "" {
			validationError(w, msg)
			return
		}
		if req.Name == "" {
			req.Name = "Scheduled Scan " + strings.Join(req.Targets, ", ")
		}
		if len(req.Name) > maxScheduleNameLen {
			validationError(w, fmt.Sprintf("schedule name too long (max %d chars)", maxScheduleNameLen))
			return
		}
		if req.Interval == "" {
			req.Interval = "daily"
		}
		intervalLower := strings.ToLower(req.Interval)
		if intervalLower == "cron" {
			// Cron expression mode: validate the cron expression
			if req.CronExpr == "" {
				validationError(w, "cron_expr is required when interval is 'cron'")
				return
			}
			if !isValidCronExpr(req.CronExpr) {
				validationError(w, fmt.Sprintf("invalid cron expression %q (expected 5-field format: min hour day month weekday)", req.CronExpr))
				return
			}
		} else if !allowedIntervals[intervalLower] {
			validationError(w, fmt.Sprintf("invalid interval %q (allowed: hourly, daily, weekly, monthly, cron)", req.Interval))
			return
		}
		if msg := validateDiscordWebhook(req.DiscordWebhook); msg != "" {
			validationError(w, msg)
			return
		}
		normalizeScheduleActivity(&req)
		req.ID = randomSlug()
		req.Enabled = true

		// Calculate first run time
		if req.OneTime && !req.NextRun.IsZero() {
			// One-time schedule: use the explicitly provided next_run as the trigger time
			// (NextRun already set by the request body)
		} else {
			req.NextRun = calculateNextRunWithCron(req.Interval, req.CronExpr, time.Now())
		}

		s.schedulesMu.Lock()
		s.schedules[req.ID] = &req
		diskCopy := req // snapshot under lock for race-free disk write
		s.schedulesMu.Unlock()

		if err := s.saveScheduleToDisk(&diskCopy); err != nil {
			log.Printf("[SCHEDULER] Error saving schedule to disk: %v", err)
			http.Error(w, "failed to save schedule: "+err.Error(), http.StatusInternalServerError)
			return
		}
		json.NewEncoder(w).Encode(req)
		return
	}
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

// handleScheduleDetail handles GET /api/schedules/{id}, PUT /api/schedules/{id}, DELETE /api/schedules/{id}, and POST /api/schedules/{id}/trigger
func (s *Server) handleScheduleDetail(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", contentTypeJSON)
	id := r.PathValue("scheduleID")
	if id == "" {
		// Legacy path: manual extraction
		path := strings.TrimPrefix(r.URL.Path, "/api/schedules/")
		parts := strings.Split(path, "/")
		if len(parts) == 0 || parts[0] == "" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		id = parts[0]
	}
	if !scheduleIDPattern.MatchString(id) {
		http.Error(w, "invalid schedule id", http.StatusBadRequest)
		return
	}

	s.schedulesMu.RLock()
	sch, exists := s.schedules[id]
	s.schedulesMu.RUnlock()

	if !exists {
		http.Error(w, "schedule not found", http.StatusNotFound)
		return
	}

	switch r.Method {
	case http.MethodGet:
		json.NewEncoder(w).Encode(sch)
		return

	case http.MethodPut:
		var req ScanSchedule
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if len(req.Targets) == 0 {
			http.Error(w, "targets are required", http.StatusBadRequest)
			return
		}

		// Validate interval
		intervalLower := strings.ToLower(req.Interval)
		if intervalLower == "cron" {
			if req.CronExpr == "" {
				validationError(w, "cron_expr is required when interval is 'cron'")
				return
			}
			if !isValidCronExpr(req.CronExpr) {
				validationError(w, fmt.Sprintf("invalid cron expression %q (expected 5-field format: min hour day month weekday)", req.CronExpr))
				return
			}
		} else if !allowedIntervals[intervalLower] && req.Interval != "" {
			validationError(w, fmt.Sprintf("invalid interval %q (allowed: hourly, daily, weekly, monthly, cron)", req.Interval))
			return
		}

		normalizeScheduleActivity(&req)

		s.schedulesMu.Lock()
		oldEnabled := sch.Enabled
		oldInterval := sch.Interval
		oldCronExpr := sch.CronExpr

		sch.Name = req.Name
		sch.Interval = req.Interval
		sch.CronExpr = req.CronExpr
		sch.OneTime = req.OneTime
		sch.Enabled = req.Enabled
		sch.Targets = req.Targets
		sch.Instruction = req.Instruction
		sch.ScanMode = req.ScanMode
		sch.SeverityFilter = req.SeverityFilter
		sch.Phases = req.Phases
		sch.ReconMode = req.ReconMode
		sch.ScanIntensity = req.ScanIntensity
		sch.CompanyName = req.CompanyName
		sch.LogoPath = req.LogoPath
		sch.DiscordWebhook = req.DiscordWebhook
		sch.Model = req.Model

		// If interval or cron_expr changed, or enabled transitioned false -> true, recalculate NextRun
		intervalChanged := sch.Interval != oldInterval || sch.CronExpr != oldCronExpr
		if intervalChanged || (sch.Enabled && !oldEnabled) {
			// For one-time schedules with an explicit future time, keep it
			if !(sch.OneTime && !req.NextRun.IsZero() && req.NextRun.After(time.Now())) {
				sch.NextRun = calculateNextRunWithCron(sch.Interval, sch.CronExpr, time.Now())
			} else {
				sch.NextRun = req.NextRun
			}
		}

		diskCopy := *sch // snapshot under lock for race-free disk write
		s.schedulesMu.Unlock()

		if err := s.saveScheduleToDisk(&diskCopy); err != nil {
			http.Error(w, "failed to save schedule: "+err.Error(), http.StatusInternalServerError)
			return
		}
		json.NewEncoder(w).Encode(&diskCopy)
		return

	case http.MethodDelete:
		s.schedulesMu.Lock()
		delete(s.schedules, id)
		s.schedulesMu.Unlock()

		if err := s.deleteScheduleFromDisk(id); err != nil {
			http.Error(w, "failed to delete schedule: "+err.Error(), http.StatusInternalServerError)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"status": "deleted"})
		return
	}

	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

// handleScheduleTrigger handles POST /api/schedules/{scheduleID}/trigger.
// Manually triggers a scheduled scan immediately.
func (s *Server) handleScheduleTrigger(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", contentTypeJSON)
	id := r.PathValue("scheduleID")
	if id == "" {
		http.Error(w, "schedule ID required", http.StatusBadRequest)
		return
	}

	s.schedulesMu.RLock()
	sch, exists := s.schedules[id]
	s.schedulesMu.RUnlock()

	if !exists {
		http.Error(w, "schedule not found", http.StatusNotFound)
		return
	}

	req := ScanRequest{
		Targets:        sch.Targets,
		Instruction:    sch.Instruction,
		ScanMode:       sch.ScanMode,
		SeverityFilter: sch.SeverityFilter,
		Phases:         sch.Phases,
		ReconMode:      sch.ReconMode,
		ScanIntensity:  sch.ScanIntensity,
		CompanyName:    sch.CompanyName,
		LogoPath:       sch.LogoPath,
		DiscordWebhook: sch.DiscordWebhook,
		Name:           sch.Name + " (Scheduled)",
		Model:          sch.Model,
	}

	scanCfg := *s.cfg
	if sch.Model != "" {
		scanCfg.LLM = sch.Model
	}
	instanceID := randomSlug()

	go s.runMultiScan(req, &scanCfg, instanceID)

	s.schedulesMu.Lock()
	sch.LastRun = time.Now()

	// Record trigger history
	histEntry := ScheduleHistoryEntry{
		TriggeredAt: sch.LastRun,
		InstanceID:  instanceID,
		Status:      "triggered",
	}
	sch.History = append(sch.History, histEntry)
	if len(sch.History) > maxScheduleHistory {
		sch.History = sch.History[len(sch.History)-maxScheduleHistory:]
	}

	diskCopy := *sch
	s.schedulesMu.Unlock()
	s.saveScheduleToDisk(&diskCopy)

	json.NewEncoder(w).Encode(map[string]string{"status": "triggered", "instance_id": instanceID})
}


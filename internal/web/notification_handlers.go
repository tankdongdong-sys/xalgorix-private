package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// ── GET /api/notifications ── List all notification channels ─────────
func (s *Server) handleListNotifications(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	list := s.listNotifyChannels()
	writeJSONStatus(w, http.StatusOK, list)
}

// ── POST /api/notifications ── Create a notification channel ─────────
func (s *Server) handleCreateNotification(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var ch NotifyChannel
	if err := json.NewDecoder(r.Body).Decode(&ch); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	if err := validateNotifyChannel(ch); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	ch.ID = "" // auto-generate
	created := s.createNotifyChannel(ch)
	created.SMTPPass = maskAPIKey(created.SMTPPass)
	created.Secret = maskAPIKey(created.Secret)
	writeJSONStatus(w, http.StatusOK, created)
}

// ── GET/PUT/DELETE /api/notifications/{channelID} ───────────────────
func (s *Server) handleNotificationDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("channelID")
	if id == "" {
		http.Error(w, "missing channel ID", http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodGet:
		ch, ok := s.getNotifyChannel(id)
		if !ok {
			http.Error(w, "channel not found", http.StatusNotFound)
			return
		}
		ch.SMTPPass = maskAPIKey(ch.SMTPPass)
		ch.Secret = maskAPIKey(ch.Secret)
		writeJSONStatus(w, http.StatusOK, ch)

	case http.MethodPut:
		var ch NotifyChannel
		if err := json.NewDecoder(r.Body).Decode(&ch); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if err := validateNotifyChannel(ch); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		// If SMTPPass is masked (all stars), keep the existing password
		if strings.Contains(ch.SMTPPass, "*") {
			existing, ok := s.getNotifyChannel(id)
			if ok {
				ch.SMTPPass = existing.SMTPPass
			}
		}

		updated, err := s.updateNotifyChannel(id, ch)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		updated.SMTPPass = maskAPIKey(updated.SMTPPass)
		updated.Secret = maskAPIKey(updated.Secret)
		writeJSONStatus(w, http.StatusOK, updated)

	case http.MethodDelete:
		if err := s.deleteNotifyChannel(id); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// ── POST /api/notifications/test ── Send a test notification ─────────
func (s *Server) handleTestNotification(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var body struct {
		ChannelID string `json:"channel_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	ch, ok := s.getNotifyChannel(body.ChannelID)
	if !ok {
		http.Error(w, "channel not found", http.StatusNotFound)
		return
	}

	msg := NotifyMessage{
		Event:     NotifyScanStart,
		Timestamp: nowRFC3339(),
		Title:     "Test Notification from Xalgorix",
		Body:      "If you received this, your notification channel is working correctly.",
	}

	// Send synchronously for test (not goroutine)
	switch ch.Type {
	case NotifyWebhook:
		sendWebhook(ch, msg)
	case NotifySlack:
		sendSlack(ch, msg)
	case NotifyEmail:
		sendEmail(ch, msg)
	}

	writeJSONStatus(w, http.StatusOK, map[string]string{"status": "sent"})
}

func validateNotifyChannel(ch NotifyChannel) error {
	ch.Name = strings.TrimSpace(ch.Name)
	if ch.Name == "" {
		return fmt.Errorf("channel name is required")
	}
	if len(ch.Name) > 200 {
		return fmt.Errorf("channel name too long (max 200 chars)")
	}

	switch ch.Type {
	case NotifyWebhook, NotifySlack:
		if ch.URL == "" {
			return fmt.Errorf("url is required for %s channels", ch.Type)
		}
		if !strings.HasPrefix(ch.URL, "http://") && !strings.HasPrefix(ch.URL, "https://") {
			return fmt.Errorf("url must start with http:// or https://")
		}
	case NotifyEmail:
		if ch.SMTPHost == "" {
			return fmt.Errorf("smtp_host is required for email channels")
		}
		if ch.FromAddr == "" {
			return fmt.Errorf("from_addr is required for email channels")
		}
		if ch.ToAddr == "" {
			return fmt.Errorf("to_addr is required for email channels")
		}
	default:
		return fmt.Errorf("invalid channel type: %q (allowed: webhook, slack, email)", ch.Type)
	}

	if len(ch.Events) == 0 {
		return fmt.Errorf("at least one event type is required")
	}
	for _, ev := range ch.Events {
		switch ev {
		case NotifyScanStart, NotifyVulnFound, NotifyScanFinish, NotifyScanFailed:
		default:
			return fmt.Errorf("invalid event type: %q", ev)
		}
	}

	if ch.MinSeverity != "" {
		rank := notifySeverityRank(ch.MinSeverity)
		if rank == 0 && ch.MinSeverity != "info" {
			return fmt.Errorf("invalid min_severity: %q", ch.MinSeverity)
		}
	}

	return nil
}

func nowRFC3339() string {
	return time.Now().Format("2006-01-02T15:04:05Z07:00")
}

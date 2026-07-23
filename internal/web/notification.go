package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/smtp"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ── Notification channel types ──────────────────────────────────────

// NotifyChannelType enumerates the supported notification backends.
type NotifyChannelType string

const (
	NotifyWebhook NotifyChannelType = "webhook" // generic HTTP POST (JSON body)
	NotifySlack   NotifyChannelType = "slack"   // Slack incoming webhook
	NotifyEmail   NotifyChannelType = "email"   // SMTP email
)

// NotifyEventType enumerates the events that can trigger notifications.
type NotifyEventType string

const (
	NotifyScanStart    NotifyEventType = "scan_start"
	NotifyVulnFound    NotifyEventType = "vuln_found"
	NotifyScanFinish   NotifyEventType = "scan_finish"
	NotifyScanFailed   NotifyEventType = "scan_failed"
)

// NotifyChannel is a persisted notification channel configuration.
type NotifyChannel struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Type        NotifyChannelType `json:"type"`
	Enabled     bool             `json:"enabled"`
	Events      []NotifyEventType `json:"events"` // which events to notify on
	CreatedAt   string           `json:"created_at"`
	UpdatedAt   string           `json:"updated_at,omitempty"`

	// ── Webhook / Slack config ──────────────────────────────────
	URL    string `json:"url,omitempty"`    // webhook/slack URL
	Secret string `json:"secret,omitempty"` // HMAC signing secret (optional)

	// ── Email config ───────────────────────────────────────────
	SMTPHost  string `json:"smtp_host,omitempty"`
	SMTPPort  int    `json:"smtp_port,omitempty"`
	SMTPUser  string `json:"smtp_user,omitempty"`
	SMTPPass  string `json:"smtp_pass,omitempty"` // stored masked on read
	FromAddr  string `json:"from_addr,omitempty"`
	ToAddr    string `json:"to_addr,omitempty"`   // comma-separated recipients

	// ── Filtering ──────────────────────────────────────────────
	MinSeverity string `json:"min_severity,omitempty"` // for vuln_found: only notify at/above
}

// NotifyMessage is the structured payload sent to all notification channels.
type NotifyMessage struct {
	Event     NotifyEventType `json:"event"`
	Timestamp string         `json:"timestamp"`
	ScanID    string         `json:"scan_id,omitempty"`
	Target    string         `json:"target,omitempty"`
	Title     string         `json:"title"`
	Body      string         `json:"body,omitempty"`
	Severity  string         `json:"severity,omitempty"` // for vuln_found
	Color     int            `json:"color,omitempty"`    // for Slack/Discord embed
}

// ── Channel registry (on Server) ────────────────────────────────────

func (s *Server) notifyDir() string {
	return filepath.Join(s.dataDir, "_notifications")
}

func (s *Server) loadNotifyChannelsFromDisk() {
	dir := s.notifyDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		log.Printf("[NOTIFY] Error reading dir: %v", err)
		return
	}
	count := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var ch NotifyChannel
		if err := json.Unmarshal(data, &ch); err != nil {
			continue
		}
		s.notifyMu.Lock()
		s.notifyChannels[ch.ID] = ch
		s.notifyMu.Unlock()
		count++
	}
	if count > 0 {
		log.Printf("[NOTIFY] Loaded %d notification channel(s)", count)
	}
}

func saveNotifyChannelToDisk(dir string, ch NotifyChannel) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(ch, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, ch.ID+".json"), data, 0644)
}

func deleteNotifyChannelFromDisk(dir, id string) error {
	p := filepath.Join(dir, id+".json")
	err := os.Remove(p)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// ── CRUD helpers ────────────────────────────────────────────────────

func (s *Server) listNotifyChannels() []NotifyChannel {
	s.notifyMu.RLock()
	defer s.notifyMu.RUnlock()
	out := make([]NotifyChannel, 0, len(s.notifyChannels))
	for _, ch := range s.notifyChannels {
		cp := ch
		cp.SMTPPass = maskAPIKey(ch.SMTPPass)
		cp.Secret = maskAPIKey(ch.Secret)
		out = append(out, cp)
	}
	return out
}

func (s *Server) getNotifyChannel(id string) (NotifyChannel, bool) {
	s.notifyMu.RLock()
	ch, ok := s.notifyChannels[id]
	s.notifyMu.RUnlock()
	return ch, ok
}

func (s *Server) createNotifyChannel(ch NotifyChannel) NotifyChannel {
	if ch.ID == "" {
		ch.ID = randomSlug()
	}
	now := time.Now().Format(time.RFC3339)
	ch.CreatedAt = now
	ch.UpdatedAt = now
	s.notifyMu.Lock()
	s.notifyChannels[ch.ID] = ch
	s.notifyMu.Unlock()
	_ = saveNotifyChannelToDisk(s.notifyDir(), ch)
	return ch
}

func (s *Server) updateNotifyChannel(id string, ch NotifyChannel) (NotifyChannel, error) {
	s.notifyMu.Lock()
	existing, ok := s.notifyChannels[id]
	if !ok {
		s.notifyMu.Unlock()
		return NotifyChannel{}, fmt.Errorf("channel %s not found", id)
	}
	ch.ID = id
	ch.CreatedAt = existing.CreatedAt
	ch.UpdatedAt = time.Now().Format(time.RFC3339)
	s.notifyChannels[id] = ch
	s.notifyMu.Unlock()
	_ = saveNotifyChannelToDisk(s.notifyDir(), ch)
	return ch, nil
}

func (s *Server) deleteNotifyChannel(id string) error {
	s.notifyMu.Lock()
	_, ok := s.notifyChannels[id]
	if !ok {
		s.notifyMu.Unlock()
		return fmt.Errorf("channel %s not found", id)
	}
	delete(s.notifyChannels, id)
	s.notifyMu.Unlock()
	return deleteNotifyChannelFromDisk(s.notifyDir(), id)
}

// ── Dispatch: send a notification to all enabled channels ───────────

// severityRank for notification filtering (duplicated from report_formats.go
// to avoid cross-file dependency issues in test builds).
func notifySeverityRank(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// dispatchNotification sends msg to every enabled channel subscribed to msg.Event.
func (s *Server) dispatchNotification(msg NotifyMessage) {
	s.notifyMu.RLock()
	channels := make([]NotifyChannel, 0, len(s.notifyChannels))
	for _, ch := range s.notifyChannels {
		if !ch.Enabled {
			continue
		}
		// Check event subscription
		subscribed := false
		for _, ev := range ch.Events {
			if ev == msg.Event {
				subscribed = true
				break
			}
		}
		if !subscribed {
			continue
		}
		// Check severity filter
		if msg.Event == NotifyVulnFound && ch.MinSeverity != "" {
			if notifySeverityRank(msg.Severity) < notifySeverityRank(ch.MinSeverity) {
				continue
			}
		}
		channels = append(channels, ch)
	}
	s.notifyMu.RUnlock()

	for _, ch := range channels {
		go func(c NotifyChannel) {
			switch c.Type {
			case NotifyWebhook:
				sendWebhook(c, msg)
			case NotifySlack:
				sendSlack(c, msg)
			case NotifyEmail:
				sendEmail(c, msg)
			}
		}(ch)
	}
}

// ── Senders ─────────────────────────────────────────────────────────

const notifyHTTPTimeout = 10 * time.Second

func sendWebhook(ch NotifyChannel, msg NotifyMessage) {
	payload, err := json.Marshal(msg)
	if err != nil {
		log.Printf("[NOTIFY:webhook] marshal error: %v", err)
		return
	}
	client := &http.Client{Timeout: notifyHTTPTimeout}
	resp, err := client.Post(ch.URL, contentTypeJSON, bytes.NewReader(payload))
	if err != nil {
		log.Printf("[NOTIFY:webhook] POST error: %v", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		log.Printf("[NOTIFY:webhook] unexpected status %d for %s", resp.StatusCode, ch.URL)
	}
}

func sendSlack(ch NotifyChannel, msg NotifyMessage) {
	// Slack incoming webhooks accept a JSON payload with text/blocks.
	// We send a simple attachment format compatible with Slack's API.
	color := "#36a64f" // green
	if msg.Color != 0 {
		switch {
		case msg.Color >= 0xFF0000:
			color = "#ff0000" // red
		case msg.Color >= 0x00FF00:
			color = "#00ff00" // green
		case msg.Color >= 0x0000FF:
			color = "#3b82f6" // blue
		}
	}
	payload := map[string]any{
		"text": msg.Title,
		"attachments": []map[string]any{
			{
				"color": color,
				"title": msg.Title,
				"text":  msg.Body,
				"fields": []map[string]any{
					{"title": "Event", "value": string(msg.Event), "short": true},
					{"title": "Target", "value": msg.Target, "short": true},
				},
				"ts": time.Now().Unix(),
			},
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		log.Printf("[NOTIFY:slack] marshal error: %v", err)
		return
	}
	client := &http.Client{Timeout: notifyHTTPTimeout}
	resp, err := client.Post(ch.URL, contentTypeJSON, bytes.NewReader(body))
	if err != nil {
		log.Printf("[NOTIFY:slack] POST error: %v", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		log.Printf("[NOTIFY:slack] unexpected status %d", resp.StatusCode)
	}
}

func sendEmail(ch NotifyChannel, msg NotifyMessage) {
	if ch.SMTPHost == "" || ch.FromAddr == "" || ch.ToAddr == "" {
		log.Printf("[NOTIFY:email] missing required config (host/from/to)")
		return
	}
	port := ch.SMTPPort
	if port == 0 {
		port = 587
	}
	addr := fmt.Sprintf("%s:%d", ch.SMTPHost, port)

	subject := fmt.Sprintf("[Xalgorix] %s", msg.Title)
	body := fmt.Sprintf("Event: %s\nScan: %s\nTarget: %s\nSeverity: %s\n\n%s",
		msg.Event, msg.ScanID, msg.Target, msg.Severity, msg.Body)

	msgBytes := []byte(fmt.Sprintf(
		"From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\n\r\n%s",
		ch.FromAddr, ch.ToAddr, subject, time.Now().Format(time.RFC1123Z), body,
	))

	var err error
	if ch.SMTPUser != "" && ch.SMTPPass != "" {
		auth := smtp.PlainAuth("", ch.SMTPUser, ch.SMTPPass, ch.SMTPHost)
		err = smtp.SendMail(addr, auth, ch.FromAddr, strings.Split(ch.ToAddr, ","), msgBytes)
	} else {
		err = smtp.SendMail(addr, nil, ch.FromAddr, strings.Split(ch.ToAddr, ","), msgBytes)
	}
	if err != nil {
		log.Printf("[NOTIFY:email] send error: %v", err)
	}
}

// Ensure notifyMu is available — declared in server.go alongside the field.
var _ sync.RWMutex // compile-time check only

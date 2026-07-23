// Package web provides the Xalgorix web UI server.
package web

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		// Reject cross-site WebSocket connections to prevent CSWSH attacks.
		// Allow if no Origin header (direct connection) or Origin matches Host.
		origin := r.Header.Get("Origin")
		if origin == "" {
			return true
		}
		// Parse origin and compare scheme+host with request Host
		if u, err := url.Parse(origin); err == nil {
			return u.Host == r.Host
		}
		return false
	},
	ReadBufferSize:  8192,
	WriteBufferSize: 32768,
}

const (
	// WebSocket keepalive settings
	wsPingInterval   = 30 * time.Second
	wsPongWait       = 60 * time.Second
	wsWriteWait      = 10 * time.Second
	wsMaxMessageSize = 8192 // max incoming message from client
	wsMaxClients     = 50
	wsSendBufSize    = 512 // buffered channel size per client
)

// wsClient wraps a WebSocket connection with a buffered send channel.
//
// Concurrency: instanceID is mutated by readPump (subscribe/unsubscribe)
// and read by broadcastToInstance / broadcastDashboard from other
// goroutines. ALL reads and writes MUST hold server.mu (RLock for reads,
// Lock for writes). The lock also guards iteration over server.clients,
// so an atomic.Pointer would be redundant and would split the invariant
// into two synchronization mechanisms.
type wsClient struct {
	conn       *websocket.Conn
	send       chan []byte
	server     *Server
	instanceID string // GUARDED BY server.mu — see struct doc.

	// authenticated is true when the WebSocket upgrade carried a valid
	// session cookie (or auth is disabled and the connection is from
	// loopback). Privileged scan-request fields like Model/APIKey/APIBase
	// are only honoured for authenticated connections — otherwise a
	// client could pivot the LLM to an attacker-controlled endpoint.
	authenticated bool
	fromLoopback  bool
}

// writePump drains the send channel and writes to the WebSocket.
// Also handles periodic ping messages for keepalive.
func (c *wsClient) writePump() {
	ticker := time.NewTicker(wsPingInterval)
	defer func() {
		ticker.Stop()
		c.conn.Close()
		c.server.removeClient(c)
	}()

	for {
		select {
		case msg, ok := <-c.send:
			c.conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
			if !ok {
				// Server closed the channel — send close frame
				c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}
			if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		case <-ticker.C:
			c.conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

// readPump reads messages from the WebSocket (scan requests).
// Also sets up pong handler for keepalive.
func (c *wsClient) readPump() {
	defer func() {
		c.server.removeClient(c)
		c.conn.Close()
	}()

	c.conn.SetReadLimit(wsMaxMessageSize)
	c.conn.SetReadDeadline(time.Now().Add(wsPongWait))
	c.conn.SetPongHandler(func(string) error {
		c.conn.SetReadDeadline(time.Now().Add(wsPongWait))
		return nil
	})

	// Single decode path. The previous "fast path" tried to detect
	// subscribe/unsubscribe via byte prefix, but it was order-dependent on
	// JSON field layout and would fall through unexpectedly. The combined
	// struct below handles all three message shapes in one Unmarshal.
	type wsInbound struct {
		Subscribe   string `json:"subscribe,omitempty"`
		Unsubscribe bool   `json:"unsubscribe,omitempty"`
		ScanRequest
	}

	for {
		_, msg, err := c.conn.ReadMessage()
		if err != nil {
			break
		}

		var in wsInbound
		if err := json.Unmarshal(msg, &in); err != nil {
			continue
		}

		// Subscribe / unsubscribe to per-instance broadcasts.
		if in.Subscribe != "" {
			c.server.mu.Lock()
			c.instanceID = in.Subscribe
			c.server.mu.Unlock()
			continue
		}
		if in.Unsubscribe {
			c.server.mu.Lock()
			c.instanceID = ""
			c.server.mu.Unlock()
			continue
		}

		// Scan request.
		if len(in.Targets) == 0 {
			continue
		}
		normalizeScanRequestActivity(&in.ScanRequest)

		// Only authenticated (or loopback-when-auth-off) clients may override
		// LLM provider settings — otherwise an attacker could repoint the
		// agent's brain to an endpoint that returns crafted tool calls.
		scanCfg := *c.server.cfg // shallow copy
		if c.authenticated {
			if in.Model != "" {
				scanCfg.LLM = in.Model
			}
			if in.APIKey != "" {
				scanCfg.APIKey = in.APIKey
			}
			if in.APIBase != "" {
				scanCfg.APIBase = in.APIBase
			}
		} else if in.Model != "" || in.APIKey != "" || in.APIBase != "" {
			log.Printf("[ws] dropping LLM-provider overrides from unauthenticated client %s", c.conn.RemoteAddr())
		}

		go c.server.runMultiScan(in.ScanRequest, &scanCfg)
	}
}

func (s *Server) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	// Enforce max client limit
	s.mu.RLock()
	numClients := len(s.clients)
	s.mu.RUnlock()
	if numClients >= wsMaxClients {
		http.Error(w, "too many connections", http.StatusServiceUnavailable)
		return
	}

	// Capture authentication state at upgrade time. authMiddleware has
	// already validated the cookie for us when auth is configured —
	// reaching this handler proves the cookie was valid. When auth is
	// off, only loopback clients get the "authenticated" capability so
	// the agent's brain can't be repointed from off-box.
	ip := clientIP(r)
	loopback := ip == "127.0.0.1" || ip == "::1" || ip == "localhost"
	authed := false
	if authConfigured(s.cfg) {
		// authMiddleware accepted this request, so the session is valid.
		authed = true
	} else {
		authed = loopback
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("WebSocket upgrade error: %v", err)
		return
	}

	client := &wsClient{
		conn:          conn,
		send:          make(chan []byte, wsSendBufSize),
		server:        s,
		authenticated: authed,
		fromLoopback:  loopback,
	}

	s.mu.Lock()
	s.clients[client] = true
	s.mu.Unlock()

	// Start write pump in a goroutine
	go client.writePump()
	// Read pump runs in this goroutine (blocks until disconnect)
	client.readPump()
}

// removeClient safely removes a client from the server's client set.
func (s *Server) removeClient(c *wsClient) {
	s.mu.Lock()
	if _, ok := s.clients[c]; ok {
		delete(s.clients, c)
		close(c.send)
	}
	s.mu.Unlock()
}

func (s *Server) broadcast(evt WSEvent) {
	evt = withEventTimestamp(evt)
	data, err := json.Marshal(evt)
	if err != nil {
		return
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	for client := range s.clients {
		select {
		case client.send <- data:
			// queued successfully
		default:
			// client send buffer full — drop the client
			log.Printf("WebSocket client send buffer full, dropping client")
			go func(c *wsClient) {
				s.removeClient(c)
				c.conn.Close()
			}(client)
		}
	}
}

// broadcastToInstance sends an event to clients subscribed to a specific instance
// and to dashboard clients without an instance subscription.
// Buffers events into the instance for replay.
func (s *Server) broadcastToInstance(instanceID string, evt WSEvent) {
	evt = withEventTimestamp(evt)
	if evt.InstanceID == "" {
		evt.InstanceID = instanceID
	}
	data, err := json.Marshal(evt)
	if err != nil {
		return
	}

	// Buffer event into instance for replay (cap at 2000)
	s.instancesMu.RLock()
	if inst, ok := s.instances[instanceID]; ok {
		inst.mu.Lock()
		if len(inst.events) < 2000 {
			inst.events = append(inst.events, evt)
		} else {
			// Keep last 1800, drop oldest
			inst.events = append(inst.events[200:], evt)
		}
		// Also buffer vulns
		if len(evt.Vulns) > 0 {
			for _, vuln := range evt.Vulns {
				appendVulnSummaryUnique(&inst.Vulns, vuln)
			}
		}
		if evt.CurrentPhase > 0 {
			inst.CurrentPhase = evt.CurrentPhase
		}
		inst.mu.Unlock()
	}
	s.instancesMu.RUnlock()

	s.mu.RLock()
	defer s.mu.RUnlock()

	for client := range s.clients {
		if client.instanceID == "" || client.instanceID == instanceID {
			select {
			case client.send <- data:
			default:
				go func(c *wsClient) {
					s.removeClient(c)
					c.conn.Close()
				}(client)
			}
		}
	}
}

// broadcastDashboard sends an event only to dashboard clients (no instance subscription).
func (s *Server) broadcastDashboard(evt WSEvent) {
	evt = withEventTimestamp(evt)
	data, err := json.Marshal(evt)
	if err != nil {
		return
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	for client := range s.clients {
		if client.instanceID == "" {
			select {
			case client.send <- data:
			default:
				go func(c *wsClient) {
					s.removeClient(c)
					c.conn.Close()
				}(client)
			}
		}
	}
}

func withEventTimestamp(evt WSEvent) WSEvent {
	if strings.TrimSpace(evt.Timestamp) == "" {
		evt.Timestamp = time.Now().Format(time.RFC3339)
	}
	return evt
}

func llmProviderLabel(model, apiBase string) string {
	provider := llmProviderKey(model, apiBase)
	switch provider {
	case "vercel":
		return "Vercel AI Gateway"
	case "minimax":
		return "MiniMax"
	case "openai":
		return "OpenAI"
	case "anthropic":
		return "Anthropic"
	case "google", "gemini":
		return "Google Gemini"
	case "deepseek":
		return "DeepSeek"
	case "groq":
		return "Groq"
	case "ollama":
		return "Ollama"
	case "":
		return "Not configured"
	default:
		return strings.ToUpper(provider[:1]) + provider[1:]
	}
}

func llmGatewayName(model, apiBase string) string {
	if llmProviderKey(model, apiBase) == "vercel" {
		return "vercel"
	}
	return ""
}

func llmProviderKey(model, apiBase string) string {
	model = strings.ToLower(strings.TrimSpace(model))
	apiBase = strings.ToLower(strings.TrimSpace(apiBase))
	if strings.Contains(apiBase, "vercel") || strings.HasPrefix(model, "vercel/") {
		return "vercel"
	}
	if idx := strings.Index(model, "/"); idx > 0 {
		return model[:idx]
	}
	switch {
	case strings.Contains(apiBase, "minimax"):
		return "minimax"
	case strings.Contains(apiBase, "anthropic"):
		return "anthropic"
	case strings.Contains(apiBase, "generativelanguage") || strings.Contains(apiBase, "googleapis"):
		return "google"
	case strings.Contains(apiBase, "deepseek"):
		return "deepseek"
	case strings.Contains(apiBase, "groq"):
		return "groq"
	case strings.Contains(apiBase, "openai"):
		return "openai"
	case strings.Contains(apiBase, "ollama") || strings.Contains(apiBase, "localhost:11434"):
		return "ollama"
	case model != "":
		return model
	default:
		return ""
	}
}

// sendDiscord sends a rich embed message to the configured Discord webhook.
func (s *Server) sendDiscord(color int, title, description string) {
	s.sendDiscordWithFile(color, title, description, "")
}

// sendDiscordWithFile sends a rich embed message with an optional file attachment to Discord.
func (s *Server) sendDiscordWithFile(color int, title, description, filePath string) {
	if s.discordWebhook == "" {
		return
	}

	// If no file, send simple embed
	if filePath == "" {
		s.sendSimpleEmbed(color, title, description)
		return
	}

	// Check if file exists
	fileData, err := os.ReadFile(filePath)
	if err != nil {
		log.Printf("Failed to read PDF for Discord: %v", err)
		// Send embed without file
		s.sendSimpleEmbed(color, title, description+" (PDF generation failed)")
		return
	}

	// Create multipart form data
	var b bytes.Buffer
	writer := multipart.NewWriter(&b)

	// Add payload JSON
	embedPayload := map[string]any{
		"username":   "Xalgorix",
		"avatar_url": "https://raw.githubusercontent.com/xalgord/xalgord/main/assets/logo.png",
		"embeds": []map[string]any{
			{
				"title":       title,
				"description": description,
				"color":       color,
				"timestamp":   time.Now().Format(time.RFC3339),
				"footer": map[string]string{
					"text": "Xalgorix — Autonomous AI Pentesting Engine",
				},
			},
		},
	}
	embedJSON, err := json.Marshal(embedPayload)
	if err != nil {
		log.Printf("Error: failed to marshal Discord embed payload: %v", err)
		return
	}
	if err := writer.WriteField("payload_json", string(embedJSON)); err != nil {
		log.Printf("Error: failed to write Discord payload field: %v", err)
		return
	}

	// Add file
	part, err := writer.CreateFormFile("file", filepath.Base(filePath))
	if err != nil {
		log.Printf("Error: failed to create form file for Discord: %v", err)
		return
	}
	if _, err := part.Write(fileData); err != nil {
		log.Printf("Error: failed to write file data for Discord: %v", err)
		return
	}
	writer.Close()

	// Capture content type before goroutine to avoid fragile writer capture
	contentType := writer.FormDataContentType()

	// Send request
	go func() {
		client := &http.Client{Timeout: discordHTTPTimeout}
		resp, err := client.Post(s.discordWebhook, contentType, &b)
		if err != nil {
			log.Printf("Discord webhook file upload error: %v", err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 && resp.StatusCode != 204 {
			respBody, readErr := io.ReadAll(resp.Body)
			if readErr != nil {
				log.Printf("Warning: failed to read Discord error response: %v", readErr)
			}
			log.Printf("Discord webhook error: %d %s", resp.StatusCode, string(respBody))
		}
	}()
}

// sendSimpleEmbed sends a simple embed without file attachment
func (s *Server) sendSimpleEmbed(color int, title, description string) {
	payload := map[string]any{
		"username":   "Xalgorix",
		"avatar_url": "https://raw.githubusercontent.com/xalgord/xalgord/main/assets/logo.png",
		"embeds": []map[string]any{
			{
				"title":       title,
				"description": description,
				"color":       color,
				"timestamp":   time.Now().Format(time.RFC3339),
				"footer": map[string]string{
					"text": "Xalgorix — Autonomous AI Pentesting Engine",
				},
			},
		},
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return
	}

	go func() {
		resp, err := http.Post(s.discordWebhook, "application/json", bytes.NewReader(body))
		if err != nil {
			log.Printf("Discord webhook error: %v", err)
			return
		}
		resp.Body.Close()
	}()
}


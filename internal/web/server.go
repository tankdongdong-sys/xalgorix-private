// Package web provides the Xalgorix web UI server.
package web

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/agent"
	"github.com/xalgord/xalgorix/v4/internal/auth"
	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/llm"
	"github.com/xalgord/xalgorix/v4/internal/providers"
	"github.com/xalgord/xalgorix/v4/internal/safe"
	"github.com/xalgord/xalgorix/v4/internal/tools/terminal"
)

// Version is set by main.go at startup — single source of truth.
var Version = "dev"

//go:embed static/*
var staticFiles embed.FS

// dashboardRoutes lists every URL pattern the dashboard mux
// registers in NewServer.Start. It exists primarily as a test
// surface so that the test in internal/web asserting
// `/oauth/callback` is NOT mounted on the dashboard mux (R13.3)
// has a single source of truth to consult — without it, that
// invariant would have to be re-derived from the call sites in
// Start every time the route surface changes.
//
// The slice is updated in lockstep with the mux.HandleFunc /
// mux.Handle calls inside Server.Start; if a route is added or
// removed there, the slice should be updated to match.
//
// Validates: Requirement 13.3 ("never registers `/oauth/callback`
// on the dashboard mux"), Requirement 15.2 (existing routes
// preserved unchanged).
var dashboardRoutes = []string{
	// Static + WebSocket roots (registered as catch-all and "/ws").
	"/",
	"/ws",

	// Existing scan / status / report / settings surface (unchanged).
	"/api/scan",
	"/api/stop",
	"/api/status",
	"/api/findings/summary",
	"/api/legacy-import/status",
	"/api/scans",
	"/api/scans/",
	"/api/schedules",
	"/api/schedules/",
	"/api/upload-targets",
	"/api/upload-instructions",
	"/api/upload-logo",
	"/uploads/logos/",
	"/api/report/",
	"/api/vulns/search",
	"/api/vulns/stats",
	"/api/settings/rate-limit",
	"/api/settings/agentmail",
	"/api/settings/llm",
	"/api/settings/llm/test",
	"/api/settings/environment",
	"/api/queue/status",
	"/api/queue/resume",
	"/api/queue/clear",
	"/api/version",
	"/api/stop-notify",
	"/api/instances",
	"/api/instances/",
	"/api/chat",
	"/api/security-assistant",
	"/api/proxy/send-http-request",
	"/api/proxy/parse-curl",

	// Dashboard auth (login/logout/status). Distinct from the new
	// /api/auth/profiles namespace below.
	"/api/auth/login",
	"/api/auth/logout",
	"/api/auth/status",

	// Provider catalog (read-only) + auth profile routes.
	"/api/providers",
	"/api/auth/profiles",
	"/api/auth/profiles/api-key",
	"/api/auth/profiles/oauth/start",
	"/api/auth/profiles/oauth/complete",
	"/api/auth/profiles/",
}

// Server is the web UI server.
type Server struct {
	cfg                  *config.Config
	port                 int
	clients              map[*wsClient]bool
	mu                   sync.RWMutex
	currentAgents        map[string]*agent.Agent // scanID → agent (replaces singleton currentAgent)
	cancelScan           context.CancelFunc      // cancels the current scan session context
	running              atomic.Bool
	stopReq              atomic.Bool
	dataDir              string
	currentScanDir       string
	currentScanID        string
	discordWebhook       string
	discordMinSeverity   string // minimum severity to send to Discord ("info", "low", "medium", "high", "critical")
	rateLimiter          *RateLimiter
	settingsMu           sync.Mutex
	instances            map[string]*ScanInstance // concurrent scan instances
	instancesMu          sync.RWMutex
	queueResumeMu        sync.Mutex
	queueResumeLaunching map[string]bool
	postScanChatFn       func(*config.Config, []llm.Message) (string, error)
	schedulesMu          sync.RWMutex
	schedules            map[string]*ScanSchedule
	templatesMu          sync.RWMutex
	templates            map[string]ScanTemplate
	notifyMu             sync.RWMutex
	notifyChannels       map[string]NotifyChannel
	shutdownChan         chan struct{}
	// admissionWake is a buffered (len=1) channel used by runMultiScan's
	// admission loop to wait fairly for a freed slot. A scan instance ending
	// signals this channel non-blockingly in its defer cleanup, waking
	// exactly one waiter per terminate. The 2-second ticker in the loop is
	// retained as a safety-net so we still re-check periodically if a wake
	// signal is missed for any reason. (R3.2, R3.6 / Property 5.)
	admissionWake chan struct{}

	// scanCache is a short-TTL in-memory cache of all scan entries,
	// preventing O(scans × vulns) disk walks on every API poll.
	// Invalidated by saveScanRecordTo and explicit invalidation calls.
	scanCache scanIndexCache

	// legacyImportCount is the number of scan records imported from the
	// pre-migration directory (~/xalgorix-data/) into the active dataDir
	// on the current server start. It is set once by importLegacyDataDir
	// and surfaced via /api/legacy-import/status so the WebUI can render
	// a one-time banner. Not persisted; resets to 0 each restart.
	// legacyImportDismissed flips to true when the WebUI dismisses the
	// banner; only valid for the current process lifetime.
	// Guarded by legacyImportMu so the short banner-status reads/writes
	// don't contend with the WebSocket-clients lock (s.mu).
	// (See findings-consistency-and-pagination spec, Property 6.)
	legacyImportMu        sync.RWMutex
	legacyImportCount     int
	legacyImportDismissed bool

	// catalog is the read-only LLM provider catalog backing the
	// GET /api/providers handler and the per-scan endpoint
	// resolver. v4.4.22 collapsed the runtime-editable JSON-backed
	// catalog into a compiled-in providers.Builtin() set;
	// providers.NewService() is unconditional and never fails. The
	// field is kept (rather than being read from a singleton) so
	// tests can swap a fixture catalog in without touching package
	// state.
	catalog *providers.Service

	// profiles is the runtime-editable credential profile store
	// backing /api/auth/profiles (Wave E task 5.2). Like catalog,
	// it is initialized in NewServer and may be nil if startup
	// failed. The catalog handlers in this task do not consult
	// profiles directly, but the field is declared here so task 5.2
	// can wire profile handlers without re-touching the Server
	// shape. Validates: Requirement 4.1.
	profiles *auth.Store

	// oauthRegistry is the OAuth driver registry consulted by
	// handleOAuthStart / handleOAuthComplete / handleProfileRefresh
	// (Wave E task 5.2). It is wired in NewServer immediately
	// after profiles via auth.RegisterDefaultDrivers so the four
	// built-in flow handlers (pkce, device_code, setup_token,
	// claude_cli_reuse) are available without further setup. A
	// nil value mirrors the catalog/profiles fields: the OAuth
	// handlers surface 503 so the rest of the dashboard keeps
	// serving traffic. Validates: Requirements 6.x, 7.x, 8.x, 9.x.
	oauthRegistry *auth.Registry
}

// NewServer creates a new web server.
func NewServer(cfg *config.Config, port int) *Server {
	// The active Data_Dir is owned by config.resolveDataDir (R6.1, R6.3) and
	// already canonicalized + created with mode 0o700 before we get here.
	// The Web_Server is a downstream consumer; it must NOT re-derive a data
	// root from $HOME or $CWD (Task 3.6 / R6.4 / R6.6) — doing so would
	// silently bypass XALGORIX_DATA_DIR and resurrect the legacy
	// ~/xalgorix-data location.
	dataDir := cfg.DataDir
	// Rate limit from config (defaults: 60 requests per minute)
	rl := NewRateLimiter(cfg.RateLimitRequests, time.Duration(cfg.RateLimitWindow)*time.Second)

	srv := &Server{
		cfg:                  cfg,
		port:                 port,
		clients:              make(map[*wsClient]bool),
		currentAgents:        make(map[string]*agent.Agent),
		dataDir:              dataDir,
		discordWebhook:       cfg.DiscordWebhook,
		discordMinSeverity:   strings.ToLower(strings.TrimSpace(cfg.DiscordMinSeverity)),
		rateLimiter:          rl,
		instances:            make(map[string]*ScanInstance),
		queueResumeLaunching: make(map[string]bool),
		// postScanChatFn is set BELOW, after srv has been
		// allocated, so the closure can capture *srv and read
		// srv.catalog / srv.profiles at call time. Those fields
		// are populated later in NewServer when the catalog and
		// profile stores load successfully; capturing the
		// pointer keeps the closure valid even when those
		// fields flip from nil to non-nil during construction.
		schedules:    make(map[string]*ScanSchedule),
		templates:    make(map[string]ScanTemplate),
		notifyChannels: make(map[string]NotifyChannel),
		shutdownChan: make(chan struct{}),
		// Buffered to length 1 so a non-blocking send from a terminating
		// scan never blocks; the buffered slot guarantees a wake signal
		// is delivered to whichever waiter is currently parked in the
		// admission select.
		admissionWake: make(chan struct{}, 1),
	}

	// Wire postScanChatFn now that srv exists. The closure reads
	// srv.catalog / srv.profiles at call time so the catalog
	// branch engages once both stores load below — the values
	// captured here are pointers, not snapshots, so a successful
	// catalog load later in NewServer is observable on every
	// subsequent invocation of postScanChatFn.
	//
	// Decision order matches llm.compositeResolver.Resolve
	// exactly (catalog non-empty → catalogResolver; otherwise
	// legacy when XALGORIX_LLM matches Legacy_Provider_Shape;
	// otherwise *ConfigError surfaced to the caller). That is
	// the contract Requirement 11.2 / Requirement 2.x require
	// for /api/scan, and putting the same resolver behind every
	// LLM call site keeps the chat-summary path consistent with
	// the per-scan path. (Wave E task 5.4.)
	srv.postScanChatFn = func(cfg *config.Config, messages []llm.Message) (string, error) {
		opts := []llm.ResolverOption{}
		if srv.catalog != nil && srv.profiles != nil {
			opts = append(opts, llm.WithCatalog(srv.catalog, srv.profiles))
		}
		opts = append(opts, llm.WithLegacy(cfg))
		resolver := llm.NewCompositeResolver(opts...)
		client := llm.NewClient(cfg, llm.WithResolver(resolver))
		client.SetContext(context.Background())
		return client.Chat(messages)
	}

	// Import legacy data dir (pre-migration ~/xalgorix-data/) into the
	// active dataDir on first start. Idempotent (sentinel-gated) and
	// non-fatal — failures are logged and the server still starts. Must
	// run BEFORE rebuildInstancesFromDisk so imported scans appear in
	// the dashboard immediately.
	imported, ierr := srv.importLegacyDataDir()
	if ierr != nil {
		log.Printf("[legacy-import] error: %v (continuing)", ierr)
	}
	srv.legacyImportCount = imported
	srv.legacyImportDismissed = false

	// Provider catalog + auth profile store.
	//
	// As of v4.4.22 the catalog is compiled-in (providers.Builtin)
	// rather than file-backed. providers.NewService is constructed
	// unconditionally and never fails. The auth profile store is
	// still file-backed under ~/.xalgorix/data/auth-profiles.json;
	// a failure there is non-fatal — the dashboard still serves
	// traffic, and the profile handlers surface the missing
	// dependency as HTTP 503 so the operator can repair the file
	// without losing access to the rest of the UI.
	//
	// auth.NewStore defers file creation until the first write, so
	// the constructor is safe to invoke unconditionally on every
	// start.
	srv.catalog = providers.NewService()
	profilePath := filepath.Join(dataDir, "auth-profiles.json")
	if store, err := auth.NewStore(profilePath, srv.catalog); err != nil {
		log.Printf("[auth] failed to load profile store at %s: %v (profile handlers will return 503)", profilePath, err)
	} else {
		srv.profiles = store
		// Wire the OAuth driver registry now that both
		// catalog + profile store are live. Driver
		// constructors in internal/auth are unexported,
		// so RegisterDefaultDrivers is the single
		// exported seam through which production code
		// stands up the canonical four-driver registry.
		// nil clock → registry uses realClock for the
		// device-code poller.
		srv.oauthRegistry = auth.NewRegistry(store, http.DefaultClient, nil)
		auth.RegisterDefaultDrivers(srv.oauthRegistry, nil)
	}

	// Rebuild instances map from disk so dashboard shows historical scans on startup
	srv.rebuildInstancesFromDisk()

	// Load schedules from disk
	srv.loadSchedulesFromDisk()

	// Load scan templates from disk
	srv.loadTemplatesFromDisk()

	// Load notification channels from disk
	srv.loadNotifyChannelsFromDisk()

	return srv
}

func (s *Server) hasPendingOrRunningInstance() bool {
	s.instancesMu.RLock()
	defer s.instancesMu.RUnlock()
	for _, inst := range s.instances {
		inst.mu.RLock()
		active := inst.Status == "pending" || inst.Status == "running"
		inst.mu.RUnlock()
		if active {
			return true
		}
	}
	return false
}

func (s *Server) hasQueueResumeLaunchingLocked() bool {
	return len(s.queueResumeLaunching) > 0
}

func (s *Server) markQueueResumeLaunchingLocked(key string) {
	key = strings.TrimSpace(key)
	if key == "" {
		key = "legacy"
	}
	if s.queueResumeLaunching == nil {
		s.queueResumeLaunching = make(map[string]bool)
	}
	s.queueResumeLaunching[key] = true
}

func (s *Server) clearQueueResumeLaunching(key string) {
	key = strings.TrimSpace(key)
	if key == "" {
		key = "legacy"
	}
	s.queueResumeMu.Lock()
	delete(s.queueResumeLaunching, key)
	s.queueResumeMu.Unlock()
}

func queueResumeEntryKey(entry queueStateEntry) string {
	if entry.state != nil && strings.TrimSpace(entry.state.InstanceID) != "" {
		return strings.TrimSpace(entry.state.InstanceID)
	}
	if entry.path != "" {
		return filepath.Clean(entry.path)
	}
	return "legacy"
}

// Start launches the web server.
func (s *Server) Start() error {
	s.initDataDir()

	// Start the background scheduler
	go s.startScheduler()

	// Reap expired session cookies in the background so the auth map cannot
	// grow unbounded from abandoned logins.
	if authConfigured(s.cfg) {
		startSessionReaper()
	}

	// Auto-start Caido proxy in background if available
	startCaidoProxy()

	staticFS, err := fs.Sub(staticFiles, "static")
	if err != nil {
		return fmt.Errorf("failed to load static files: %w", err)
	}

	mux := http.NewServeMux()
	// SPA handler: serve static files if they exist, otherwise serve index.html
	fileServer := http.FileServer(http.FS(staticFS))
	// fs.Sub on embed.FS returns an fs.FS that does implement ReadFileFS today,
	// but assert with comma-ok so a future runtime change can't crash the server.
	rfs, hasRfs := staticFS.(fs.ReadFileFS)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		setWebUICacheHeaders(w)
		// Try to serve the static file
		path := r.URL.Path
		if path == "/" {
			fileServer.ServeHTTP(w, r)
			return
		}
		// Check if it's a real static file. Vite serves assets from the
		// static root (/app.js, /style.css, /chunks/...), while older builds
		// may request /static/app.js. staticFS already points at that root.
		strippedPath := strings.TrimPrefix(path, "/")
		strippedPath = strings.TrimPrefix(strippedPath, "static/")
		if hasRfs {
			if f, err := rfs.ReadFile(strippedPath); err == nil && f != nil {
				// Rewrite URL to serve from staticFS root (which is already "static")
				r.URL.Path = "/" + strippedPath
				fileServer.ServeHTTP(w, r)
				return
			}
		}
		// Known static asset paths that didn't resolve to a real file are
		// genuine 404s. App routes may contain dots in path params (for
		// example scan ids derived from hostnames), so don't treat every
		// dotted path as a file.
		if isStaticWebAssetPath(path) {
			http.NotFound(w, r)
			return
		}
		// Not a static file — serve index.html (SPA catch-all)
		r.URL.Path = "/"
		fileServer.ServeHTTP(w, r)
	})
	mux.HandleFunc("/ws", s.handleWebSocket)

	// ── Scan API ─────────────────────────────────────────────────
	mux.HandleFunc("POST /api/scan", s.handleScan)
	mux.HandleFunc("POST /api/stop", s.handleStop)
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/findings/summary", s.handleFindingsSummary)
	mux.HandleFunc("GET /api/legacy-import/status", s.handleLegacyImportStatus)
	mux.HandleFunc("GET /api/scans", s.handleListScans)

	// Scan sub-resources — Go 1.22+ method+pattern routing replaces
	// the old fragile strings.Contains/HasSuffix manual dispatch.
	mux.HandleFunc("GET /api/scans/{scanID}", s.handleGetScan)
	mux.HandleFunc("DELETE /api/scans/{scanID}/vulns/{vulnID}", s.handleDeleteVuln)
	mux.HandleFunc("POST /api/scans/{scanID}/vulns/{vulnID}/verify", s.handleVulnVerify)
	mux.HandleFunc("POST /api/scans/{scanID}/vulns/{vulnID}/reanalyze", s.handleVulnReanalyze)
	mux.HandleFunc("PATCH /api/scans/{scanID}/vulns/{vulnID}/status", s.handleVulnStatusUpdate)
	mux.HandleFunc("PUT /api/scans/{scanID}/vulns/{vulnID}/tags", s.handleVulnTagsUpdate)
	mux.HandleFunc("PATCH /api/scans/{scanID}/vulns/bulk-status", s.handleVulnBulkStatusUpdate)

	mux.HandleFunc("GET /api/schedules", s.handleSchedules)
	mux.HandleFunc("POST /api/schedules", s.handleSchedules)
	mux.HandleFunc("GET /api/schedules/{scheduleID}", s.handleScheduleDetail)
	mux.HandleFunc("PUT /api/schedules/{scheduleID}", s.handleScheduleDetail)
	mux.HandleFunc("DELETE /api/schedules/{scheduleID}", s.handleScheduleDetail)
	mux.HandleFunc("POST /api/schedules/{scheduleID}/trigger", s.handleScheduleTrigger)

	mux.HandleFunc("GET /api/templates", s.handleListTemplates)
	mux.HandleFunc("POST /api/templates", s.handleCreateTemplate)
	mux.HandleFunc("GET /api/templates/{templateID}", s.handleTemplateDetail)
	mux.HandleFunc("PUT /api/templates/{templateID}", s.handleTemplateDetail)
	mux.HandleFunc("DELETE /api/templates/{templateID}", s.handleTemplateDetail)

	mux.HandleFunc("GET /api/notifications", s.handleListNotifications)
	mux.HandleFunc("POST /api/notifications", s.handleCreateNotification)
	mux.HandleFunc("GET /api/notifications/{channelID}", s.handleNotificationDetail)
	mux.HandleFunc("PUT /api/notifications/{channelID}", s.handleNotificationDetail)
	mux.HandleFunc("DELETE /api/notifications/{channelID}", s.handleNotificationDetail)
	mux.HandleFunc("POST /api/notifications/test", s.handleTestNotification)

	// ── F2: Valuable enhancements ──────────────────────────────────
	mux.HandleFunc("GET /api/instances/{instanceID}/eta", s.handleScanETA)
	mux.HandleFunc("GET /api/vulns/trend", s.handleScanTrend)
	mux.HandleFunc("GET /api/config/export", s.handleConfigExport)
	mux.HandleFunc("POST /api/config/import", s.handleConfigImport)
	mux.HandleFunc("GET /api/settings/severity-levels", s.handleSeverityLevels)
	mux.HandleFunc("GET /api/settings/api-keys", s.handleAPIKeys)

	mux.HandleFunc("POST /api/upload-targets", s.handleUploadTargets)
	mux.HandleFunc("POST /api/upload-instructions", s.handleUploadInstructions)
	mux.HandleFunc("POST /api/upload-logo", s.handleUploadLogo)
	// Serve uploaded logos
	logosDir := filepath.Join(s.dataDir, "logos")
	os.MkdirAll(logosDir, 0755)
	mux.Handle("/uploads/logos/", http.StripPrefix("/uploads/logos/", http.FileServer(http.Dir(logosDir))))
	mux.HandleFunc("GET /api/report/{scanID}", s.handleDownloadReportFormat)
	mux.HandleFunc("GET /api/vulns/search", s.handleVulnSearch)
	mux.HandleFunc("GET /api/vulns/stats", s.handleVulnStats)
	mux.HandleFunc("GET /api/scans/compare", s.handleScanCompare)
	mux.HandleFunc("GET /api/settings/rate-limit", s.handleRateLimit)
	mux.HandleFunc("POST /api/settings/rate-limit", s.handleRateLimit)
	mux.HandleFunc("GET /api/settings/agentmail", s.handleAgentMailSettings)
	mux.HandleFunc("POST /api/settings/agentmail", s.handleAgentMailSettings)
	mux.HandleFunc("GET /api/settings/llm", s.handleLLMSettings)
	mux.HandleFunc("POST /api/settings/llm", s.handleLLMSettings)
	mux.HandleFunc("POST /api/settings/llm/test", s.handleLLMTest)
	mux.HandleFunc("GET /api/settings/environment", s.handleEnvironmentSettings)
	mux.HandleFunc("POST /api/settings/environment", s.handleEnvironmentSettings)
	mux.HandleFunc("GET /api/queue/status", s.handleQueueStatus)
	mux.HandleFunc("POST /api/queue/resume", s.handleQueueResume)
	mux.HandleFunc("POST /api/queue/clear", s.handleQueueClear)
	mux.HandleFunc("GET /api/version", s.handleVersion)
	mux.HandleFunc("POST /api/stop-notify", s.handleStopNotify)
	mux.HandleFunc("GET /api/instances", s.handleInstances)

	// Instance sub-resources
	mux.HandleFunc("GET /api/instances/{instanceID}", s.handleInstanceAction)
	mux.HandleFunc("POST /api/instances/{instanceID}/stop", s.handleInstanceStop)
	mux.HandleFunc("POST /api/instances/{instanceID}/start", s.handleInstanceAction)
	mux.HandleFunc("POST /api/instances/{instanceID}/pause", s.handleInstanceAction)
	mux.HandleFunc("POST /api/instances/{instanceID}/resume", s.handleInstanceAction)
	mux.HandleFunc("POST /api/instances/{instanceID}/restart", s.handleInstanceAction)
	mux.HandleFunc("DELETE /api/instances/{instanceID}", s.handleInstanceAction)
	mux.HandleFunc("GET /api/instances/{instanceID}/events", s.handleInstanceAction)

	mux.HandleFunc("POST /api/chat", s.handleChat)
	mux.HandleFunc("POST /api/security-assistant", s.handleSecurityAssistant)

	// HTTP proxy & curl parsing for built-in vulnerability verification
	mux.HandleFunc("POST /api/proxy/send-http-request", s.handleHttpProxyRequest)
	mux.HandleFunc("POST /api/proxy/parse-curl", s.handleCurlParse)

	// Auth routes (these are public — authMiddleware skips them)
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/auth/status", s.handleAuthStatus)

	// ── Provider catalog + auth profile routes (Wave E task 5.4) ──
	//
	// All these routes mount on the same mux as the rest of /api/*,
	// so they inherit:
	//   • authMw  — Authenticated_Operator gate (R12.4) plus the
	//               global isCSRFSafe check that wraps every
	//               state-changing /api/* request (R12.5).
	//   • rlMw    — the per-IP token-bucket rate limiter applied to
	//               every API route.
	//
	// We deliberately do NOT register `/oauth/callback` here — the
	// PKCE driver allocates its own ephemeral 127.0.0.1 listener
	// per flow start (R13.1, R13.3). Putting the callback on the
	// dashboard mux would expose it to CSRF and to any long-lived
	// network exposure the operator chooses; the per-flow listener
	// avoids both. The dashboardRoutes slice below is consulted in
	// tests to assert this invariant continues to hold.
	mux.HandleFunc("GET /api/providers", s.handleListProviders)
	mux.HandleFunc("GET /api/auth/profiles", s.handleListProfiles)
	mux.HandleFunc("POST /api/auth/profiles/api-key", s.handleCreateAPIKeyProfile)
	mux.HandleFunc("POST /api/auth/profiles/oauth/start", s.handleOAuthStart)
	mux.HandleFunc("POST /api/auth/profiles/oauth/complete", s.handleOAuthComplete)
	mux.HandleFunc("DELETE /api/auth/profiles/{profileKey}", s.handleDeleteProfile)
	mux.HandleFunc("POST /api/auth/profiles/{profileKey}/refresh", s.handleProfileRefresh)

	// Wrap with auth middleware (outermost) then rate limiting
	authMw := authMiddleware(s.cfg)
	rlMiddleware := rateLimitMiddleware(s.rateLimiter)

	// Bind to a specific interface. Default is 127.0.0.1 (loopback) so a
	// fresh install isn't exposed to the network. Operators who want
	// external access set XALGORIX_BIND=0.0.0.0 explicitly — and in that
	// case auth MUST be configured or we refuse to start. This is a
	// deliberate safety choice: the dashboard can launch arbitrary scans
	// and a chat tool with the LLM, so an open port is a control plane.
	bindAddr := s.cfg.BindAddr
	if bindAddr == "" {
		bindAddr = "127.0.0.1"
	}
	isLoopback := bindAddr == "127.0.0.1" || bindAddr == "::1" || bindAddr == "localhost"
	if !isLoopback && !authConfigured(s.cfg) {
		return fmt.Errorf(
			"refusing to bind to non-loopback address %q without auth: set XALGORIX_USERNAME and either XALGORIX_PASSWORD_HASH (bcrypt) or XALGORIX_PASSWORD in ~/.xalgorix.env, or set XALGORIX_BIND=127.0.0.1",
			bindAddr,
		)
	}
	addr := fmt.Sprintf("%s:%d", bindAddr, s.port)
	if isLoopback {
		log.Printf("Xalgorix Web UI → http://%s:%d (loopback only)", bindAddr, s.port)
	} else {
		log.Printf("Xalgorix Web UI → http://%s:%d (NETWORK-EXPOSED)", bindAddr, s.port)
	}
	log.Printf("Scan data → %s", s.dataDir)
	log.Printf("Rate limiting: %d requests/%ds per IP", s.cfg.RateLimitRequests, s.cfg.RateLimitWindow)
	if authConfigured(s.cfg) {
		authMode := "plaintext"
		if s.cfg.PasswordHash != "" {
			authMode = "bcrypt"
		}
		log.Printf("Authentication enabled (user: %s, password: %s)", s.cfg.Username, authMode)
	} else {
		log.Printf("Authentication disabled — listening on loopback only. Set XALGORIX_USERNAME and XALGORIX_PASSWORD_HASH in ~/.xalgorix.env to enable.")
	}

	// ── Auto-resume interrupted scan queue after short startup delay ──
	// Gate the resume on no scan having started in the meantime — without
	// this, a user request arriving in the first 5 seconds would race with
	// the auto-resume goroutine and both runMultiScan calls would stomp
	// on the same cancelScan field.
	go func() {
		time.Sleep(autoResumeStartupDelay) // let HTTP server fully initialize
		s.queueResumeMu.Lock()
		defer s.queueResumeMu.Unlock()
		if s.running.Load() || s.hasPendingOrRunningInstance() || s.hasQueueResumeLaunchingLocked() {
			log.Printf("[AUTO-RESUME] Skipping — a scan is already pending or running.")
			return
		}
		entries := autoResumeQueueEntries(s.validQueueStateEntries(true))
		if len(entries) == 0 {
			return
		}

		// Filter out queue-state entries whose corresponding scan record on
		// disk is in a terminal state (stopped / finished / failed).  Without
		// this check, a scan that was explicitly stopped by the user (or that
		// already ran to completion) could be re-launched on the next server
		// restart if a stale queue_state file leaked or was preserved by a
		// signal shutdown.
		var resumed []queueStateEntry
		for _, entry := range entries {
			instanceID := entry.state.InstanceID
			if instanceID == "" {
				resumed = append(resumed, entry)
				continue
			}
			_, rec := s.findScanByID(instanceID)
			if rec == nil {
				// Orphaned queue state — no matching scan record on disk.
				// Clear it to prevent a zombie re-launch.
				log.Printf("[AUTO-RESUME] Skipping %s — no matching scan record on disk (clearing orphaned queue state)", instanceID)
				s.clearQueueStatePath(entry.path)
				continue
			}
			terminal := rec.Status == "stopped" || rec.Status == "finished" || rec.Status == "failed"
			if terminal && rec.InstanceID == instanceID {
				log.Printf("[AUTO-RESUME] Skipping %s — scan record on disk is %s (StopReason=%s)", instanceID, rec.Status, rec.StopReason)
				s.clearQueueStatePath(entry.path)
				continue
			}
			resumed = append(resumed, entry)
		}

		if len(resumed) == 0 {
			return
		}
		log.Printf("[AUTO-RESUME] Resuming %d interrupted scan queue(s)", len(resumed))
		for _, entry := range resumed {
			req := scanRequestFromQueueState(entry.state, entry.path)
			if len(req.Targets) == 0 {
				continue
			}
			instanceID := entry.state.InstanceID
			log.Printf("[AUTO-RESUME] Resuming interrupted scan queue %s: %d targets from index %d", instanceID, len(req.Targets), entry.state.CurrentIdx)
			scanCfg := *s.cfg
			resumeKey := queueResumeEntryKey(entry)
			s.markQueueResumeLaunchingLocked(resumeKey)
			go func(req ScanRequest, scanCfg config.Config, instanceID, resumeKey string) {
				defer s.clearQueueResumeLaunching(resumeKey)
				s.runMultiScan(req, &scanCfg, instanceID)
			}(req, scanCfg, instanceID, resumeKey)
		}
	}()

	// ── Graceful shutdown on SIGTERM/SIGINT ──
	httpServer := &http.Server{
		Addr: addr,
		// safe.HTTPMiddleware MUST be the outermost wrapper so it catches
		// panics from every layer below it (auth, rate-limit, mux,
		// individual handlers). On panic it increments PanicsRecovered,
		// emits a structured log line with stack trace, and returns 500.
		Handler: safe.HTTPMiddleware(authMw(rlMiddleware(maxBodyMiddleware(mux)))),
	}

	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
		sig := <-sigCh
		log.Printf("[SHUTDOWN] Received signal %s — saving state and shutting down gracefully", sig)

		// Stop the background scheduler
		close(s.shutdownChan)

		// Stop all running scans so they save queue state
		s.stopReq.Store(true)
		s.mu.Lock()
		if s.cancelScan != nil {
			s.cancelScan()
		}
		for _, agnt := range s.currentAgents {
			if agnt != nil {
				agnt.Stop()
			}
		}
		s.mu.Unlock()

		// Stop all instances
		s.instancesMu.RLock()
		for _, inst := range s.instances {
			inst.mu.Lock()
			if inst.Status == "running" {
				inst.Status = "stopped"
				inst.StopReason = "signal_" + sig.String()
				inst.FinishedAt = time.Now().Format(time.RFC3339)
				if inst.agent != nil {
					inst.agent.Stop()
				}
			}
			inst.mu.Unlock()
		}
		s.instancesMu.RUnlock()

		terminal.KillAllProcesses()

		// Send Discord notification. Use sig.String() explicitly so we get
		// "terminated"/"interrupt" rather than a numeric fallback for any
		// os.Signal implementation that doesn't satisfy fmt.Stringer.
		if s.discordWebhook != "" {
			s.sendDiscord(0xff6b6b, "🔄 Xalgorix Restarting", fmt.Sprintf("Service received %s signal. Saving state and restarting.\nInterrupted scans will auto-resume.", sig.String()))
		}

		// Give scans a moment to save their queue state
		time.Sleep(shutdownScanSaveDelay)

		// Graceful HTTP shutdown (5s deadline for in-flight requests)
		ctx, cancel := context.WithTimeout(context.Background(), shutdownHTTPTimeout)
		defer cancel()
		if err := httpServer.Shutdown(ctx); err != nil {
			log.Printf("[SHUTDOWN] HTTP shutdown error: %v", err)
		}

		s.rateLimiter.Stop()
		log.Printf("[SHUTDOWN] Graceful shutdown complete")
	}()

	err = httpServer.ListenAndServe()
	if err == http.ErrServerClosed {
		return nil // graceful shutdown
	}
	return err
}

// initDataDir is a thin wrapper around cfg.DataDir (Task 3.6 / R6.4, R6.6):
// the directory is already canonicalized and created with mode 0o700 by
// config.resolveDataDir at startup, so the MkdirAll below is belt-and-
// suspenders — it covers the narrow window where a test or operator
// removes the directory between config load and Server.Start. The
// function's real job is the per-startup cleanup of stale scan dirs and
// the surfacing of any interrupted scan queues for auto-resume.
func (s *Server) initDataDir() {
	if err := os.MkdirAll(s.dataDir, 0o700); err != nil {
		log.Printf("Error: failed to create data directory %s: %v", s.dataDir, err)
	}

	// Cleanup scans older than 30 days
	entries, _ := os.ReadDir(s.dataDir)
	cutoff := time.Now().AddDate(0, 0, -30)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		// Explicitly skip folder names starting with '_' or named 'logos'
		if strings.HasPrefix(e.Name(), "_") || e.Name() == "logos" {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			os.RemoveAll(filepath.Join(s.dataDir, e.Name()))
			log.Printf("Cleaned up old scan: %s", e.Name())
		}
	}

	// Check for interrupted queues — will auto-resume after server starts
	if entries := s.validQueueStateEntries(true); len(entries) > 0 {
		remaining := 0
		for _, entry := range entries {
			remaining += len(entry.state.Targets) - entry.state.CurrentIdx
		}
		log.Printf("Found %d interrupted scan queue(s): %d targets remaining (will auto-resume in 5s)", len(entries), remaining)
	}
}


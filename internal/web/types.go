// Package web provides the Xalgorix web UI server.
package web

import (
	"context"
	"sync"
	"github.com/xalgord/xalgorix/v4/internal/agent"
	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/llm"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
)

// ScanRequest is the JSON body for starting a scan.
type ScanRequest struct {
	Targets        []string `json:"targets"`
	Instruction    string   `json:"instruction"`
	ScanMode       string   `json:"scan_mode"`       // "single" or "wildcard"
	Model          string   `json:"model"`           // e.g. "minimax/MiniMax-M2.5"
	APIKey         string   `json:"api_key"`         // provider API key
	APIBase        string   `json:"api_base"`        // provider API base URL
	DiscordWebhook string   `json:"discord_webhook"` // Discord webhook URL
	SeverityFilter []string `json:"severity_filter"` // e.g. ["critical", "high"]
	Name           string   `json:"name"`            // user-defined scan name
	SaveOnly       bool     `json:"save_only"`       // if true, save scan config without starting
	Phases         []int    `json:"phases"`          // selected methodology phases (empty = all)
	ReconMode      string   `json:"recon_mode"`      // active or passive reconnaissance
	ScanIntensity  string   `json:"scan_intensity"`  // active or passive testing/scanning
	CompanyName    string   `json:"company_name"`    // report branding: company name
	LogoPath       string   `json:"logo_path"`       // report branding: logo file path
	// ProviderProfile is the optional "<provider>:<profileId>" key
	// (e.g. "openai:default") that selects an Auth_Profile from
	// Profile_Store for this scan. When set on a request from an
	// Authenticated_Operator, resolveScanCredentials maps it to a
	// (baseURL, auth_method, credentials) tuple at scan start. When
	// empty, the existing legacy / catalog-default resolver path is
	// used. Ad-hoc Model/APIKey/APIBase fields still take precedence
	// per Requirement 11.4.
	// Validates: Requirements 11.1, 11.2, 11.5.
	ProviderProfile string `json:"provider_profile,omitempty"`
	// TemplateID references a saved ScanTemplate. When set, the
	// template's fields are overlayed onto the request before
	// validation — any field explicitly provided by the caller
	// takes precedence over the template default.
	TemplateID string `json:"template_id,omitempty"`
	// Internal fields — `json:"-"` makes them un-settable from the wire.
	// Critical: a client must not be able to set InstanceID to spoof
	// broadcasts to another scan, or set IsResume to bypass the resume
	// codepath's safety checks.
	InstanceID           string   `json:"-"` // parent instance ID, threaded server-side
	IsResume             bool     `json:"-"` // true when auto-resuming after restart
	ResumeQueueStatePath string   `json:"-"`
	ResumeActiveTarget   string   `json:"-"`
	ResumeScanDir        string   `json:"-"`
	ResumeScanID         string   `json:"-"`
	ResumeSubScanTarget  string   `json:"-"`
	ResumeSubScanDir     string   `json:"-"`
	ResumeSubScanID      string   `json:"-"`
	ResumeSubdomains     []string `json:"-"`
	ResumeSubIndex       int      `json:"-"`
	ResumeDiscoveryDone  bool     `json:"-"`
	ResumeOriginalTarget int      `json:"-"`
}

// WSEvent is a WebSocket message sent to clients.
type WSEvent struct {
	Type           string            `json:"type"`
	Content        string            `json:"content,omitempty"`
	ToolName       string            `json:"tool_name,omitempty"`
	ToolArgs       map[string]string `json:"tool_args,omitempty"`
	Output         string            `json:"output,omitempty"`
	Error          string            `json:"error,omitempty"`
	AgentID        string            `json:"agent_id,omitempty"`
	InstanceID     string            `json:"instance_id,omitempty"`
	Timestamp      string            `json:"timestamp,omitempty"`
	Vulns          []VulnSummary     `json:"vulns,omitempty"`
	TargetIndex    int               `json:"target_index,omitempty"`
	TotalTargets   int               `json:"total_targets,omitempty"`
	Target         string            `json:"target,omitempty"`
	TotalTokens    int               `json:"total_tokens,omitempty"`
	SubTargetIndex int               `json:"sub_target_index,omitempty"` // subdomain index within a wildcard target
	SubTargetTotal int               `json:"sub_target_total,omitempty"` // total subdomains for current wildcard target
	ParentTarget   string            `json:"parent_target,omitempty"`    // parent domain for subdomain scans
	CurrentPhase   int               `json:"current_phase,omitempty"`    // inferred active methodology phase
	ToolStatus     string            `json:"tool_status,omitempty"`      // tool status: "success", "error", "blocked", "stuck"
}

// VulnSummary is a simplified vulnerability for the UI.
type VulnSummary struct {
	ID                 string  `json:"id"`
	Title              string  `json:"title"`
	Severity           string  `json:"severity"`
	Target             string  `json:"target,omitempty"`
	Endpoint           string  `json:"endpoint"`
	CVSS               float64 `json:"cvss"`
	CVSSVector         string  `json:"cvss_vector,omitempty"`
	Description        string  `json:"description,omitempty"`
	Impact             string  `json:"impact,omitempty"`
	Method             string  `json:"method,omitempty"`
	CVE                string  `json:"cve,omitempty"`
	CWE                string  `json:"cwe_id,omitempty"`
	OWASP              string  `json:"owasp,omitempty"`
	OWASPCategory      string  `json:"owasp_category,omitempty"` // OWASP Top 10 2021 category (e.g. "A01:2021-Broken Access Control")
	TechnicalAnalysis  string  `json:"technical_analysis,omitempty"`
	PoCDescription     string  `json:"poc_description,omitempty"`
	PoCScript          string  `json:"poc_script,omitempty"`
	HttpPoC            string  `json:"http_poc,omitempty"`    // standardized curl/HTTP PoC for one-click replay
	Remediation        string  `json:"remediation,omitempty"`
	ExploitationProof  string  `json:"exploitation_proof,omitempty"`
	VerificationMethod string  `json:"verification_method,omitempty"`
	Status             string  `json:"status,omitempty"`        // open, confirmed, false_positive, accepted, risk_accepted, remediated
	Tags               []string `json:"tags,omitempty"`         // user-defined tags for categorization
	FirstSeen          string   `json:"first_seen,omitempty"`   // ISO 8601 timestamp when first reported
	LastSeen           string   `json:"last_seen,omitempty"`    // ISO 8601 timestamp when last seen/deduplicated
	DuplicateCount     int      `json:"duplicate_count,omitempty"` // number of times this vulnerability was re-reported
}

// VulnStatus constants define the allowed vulnerability lifecycle states.
const (
	VulnStatusOpen          = "open"           // Newly reported, untriaged
	VulnStatusConfirmed     = "confirmed"      // Verified as a real vulnerability
	VulnStatusFalsePositive = "false_positive" // Determined not to be a real vulnerability
	VulnStatusAccepted      = "accepted"       // Acknowledged but no fix planned (business decision)
	VulnStatusRiskAccepted  = "risk_accepted"  // Risk formally accepted by stakeholder
	VulnStatusRemediated    = "remediated"     // Fix confirmed via re-testing
)

// AllowedVulnStatuses is the set of valid vulnerability status values.
var AllowedVulnStatuses = map[string]bool{
	VulnStatusOpen:          true,
	VulnStatusConfirmed:     true,
	VulnStatusFalsePositive: true,
	VulnStatusAccepted:      true,
	VulnStatusRiskAccepted:  true,
	VulnStatusRemediated:    true,
}

// HttpProxyRequest is sent from the WebUI to proxy an HTTP request through the server.
type HttpProxyRequest struct {
	URL             string            `json:"url"`
	Method          string            `json:"method"`
	Headers         map[string]string `json:"headers,omitempty"`
	Body            string            `json:"body,omitempty"`
	Timeout         int               `json:"timeout,omitempty"`
	FollowRedirects *bool             `json:"follow_redirects,omitempty"` // nil = default true
}

// HttpProxyResponse is returned after proxying an HTTP request.
type HttpProxyResponse struct {
	StatusCode  int               `json:"status_code"`
	StatusText  string            `json:"status_text"`
	Headers     map[string]string `json:"headers"`
	Body        string            `json:"body"`
	ElapsedMs   float64           `json:"elapsed_ms"`
	Truncated   bool              `json:"truncated"`
	BodySize    int               `json:"body_size"`
	ContentType string            `json:"content_type"`
	Error       string            `json:"error,omitempty"`
}

// CurlParseRequest contains a curl command string to parse.
type CurlParseRequest struct {
	CurlCommand string `json:"curl_command"`
}

// CurlParseResponse contains the parsed HTTP request components.
type CurlParseResponse struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body,omitempty"`
	Error   string            `json:"error,omitempty"`
}

// SubScanSummary is a child target scanned as part of a wildcard parent scan.
type SubScanSummary struct {
	ID          string `json:"id"`
	Target      string `json:"target"`
	StartedAt   string `json:"started_at,omitempty"`
	FinishedAt  string `json:"finished_at,omitempty"`
	Status      string `json:"status"`
	VulnCount   int    `json:"vuln_count"`
	TotalTokens int    `json:"total_tokens"`
}

// ScanRecord is a persisted scan result.
type ScanRecord struct {
	ID                       string           `json:"id"`
	InstanceID               string           `json:"instance_id,omitempty"` // parent queue/instance id returned by /api/scan
	Name                     string           `json:"name,omitempty"`        // user-defined scan name
	Target                   string           `json:"target"`
	ParentTarget             string           `json:"parent_target,omitempty"` // parent domain for subdomain scans (wildcard mode)
	StartedAt                string           `json:"started_at"`
	FinishedAt               string           `json:"finished_at,omitempty"`
	Status                   string           `json:"status"`                               // saved, running, finished, stopped
	StopReason               string           `json:"stop_reason,omitempty"`                // why scan stopped (error, user, watchdog, etc.)
	ScanMode                 string           `json:"scan_mode,omitempty"`                  // single, wildcard, dast
	Instruction              string           `json:"instruction,omitempty"`                // custom scan instructions
	SeverityFilter           []string         `json:"severity_filter,omitempty"`            // severity filter for scan
	DiscordWebhook           string           `json:"discord_webhook,omitempty"`            // discord notification webhook
	DiscordWebhookConfigured bool             `json:"discord_webhook_configured,omitempty"` // true when a per-scan or global webhook is configured
	ReconMode                string           `json:"recon_mode,omitempty"`                 // active or passive reconnaissance
	ScanIntensity            string           `json:"scan_intensity,omitempty"`             // active or passive testing/scanning
	Events                   []WSEvent        `json:"events"`
	Vulns                    []VulnSummary    `json:"vulns"`
	TotalTokens              int              `json:"total_tokens"`
	Iterations               int              `json:"iterations"`
	ToolCalls                int              `json:"tool_calls"`
	CompanyName              string           `json:"company_name,omitempty"` // report branding: company name
	LogoPath                 string           `json:"logo_path,omitempty"`    // report branding: logo path
	Phases                   []int            `json:"phases,omitempty"`       // selected methodology phases
	CurrentPhase             int              `json:"current_phase,omitempty"`
	SubScans                 []SubScanSummary `json:"sub_scans,omitempty"`
	SubScanTotal             int              `json:"sub_scan_total,omitempty"`
	SubScanCompleted         int              `json:"sub_scan_completed,omitempty"`
	SubScanRunning           int              `json:"sub_scan_running,omitempty"`
	SubScanRemaining         int              `json:"sub_scan_remaining,omitempty"`
}

// QueueState persists scan queue state for recovery after restart
type QueueState struct {
	InstanceID            string   `json:"instance_id,omitempty"`
	Targets               []string `json:"targets"`
	CurrentIdx            int      `json:"current_idx"`
	Instruction           string   `json:"instruction"`
	ScanMode              string   `json:"scan_mode"`
	StartedAt             string   `json:"started_at"`
	Active                bool     `json:"active"`
	Name                  string   `json:"name,omitempty"`
	SeverityFilter        []string `json:"severity_filter,omitempty"`
	Phases                []int    `json:"phases,omitempty"`
	ReconMode             string   `json:"recon_mode,omitempty"`
	ScanIntensity         string   `json:"scan_intensity,omitempty"`
	CompanyName           string   `json:"company_name,omitempty"`
	LogoPath              string   `json:"logo_path,omitempty"`
	DiscordWebhook        string   `json:"discord_webhook,omitempty"`
	Paused                bool     `json:"paused,omitempty"`
	ActiveTarget          string   `json:"active_target,omitempty"`
	ActiveScanDir         string   `json:"active_scan_dir,omitempty"`
	ActiveScanID          string   `json:"active_scan_id,omitempty"`
	WildcardActiveTarget  string   `json:"wildcard_active_target,omitempty"`
	WildcardActiveScanDir string   `json:"wildcard_active_scan_dir,omitempty"`
	WildcardActiveScanID  string   `json:"wildcard_active_scan_id,omitempty"`
	WildcardDiscoveryDone bool     `json:"wildcard_discovery_done,omitempty"`
	WildcardSubdomains    []string `json:"wildcard_subdomains,omitempty"`
	WildcardSubIndex      int      `json:"wildcard_sub_index,omitempty"`
}

// ScanInstance represents a running or completed scan instance.
type ScanInstance struct {
	ID                string        `json:"id"`
	Name              string        `json:"name,omitempty"` // user-defined scan name
	Targets           string        `json:"targets"`
	ParentTarget      string        `json:"parent_target,omitempty"` // parent domain for subdomain scans
	Status            string        `json:"status"`                  // saved, running, paused, finished, stopped
	StartedAt         string        `json:"started_at"`
	FinishedAt        string        `json:"finished_at,omitempty"`
	StopReason        string        `json:"stop_reason,omitempty"` // why stopped (user, error, watchdog)
	Iterations        int           `json:"iterations"`
	ToolCalls         int           `json:"tool_calls"`
	VulnCount         int           `json:"vuln_count"`
	TotalTokens       int           `json:"total_tokens"`
	ScanMode          string        `json:"scan_mode"`
	Instruction       string        `json:"instruction,omitempty"`     // custom scan instructions for restart
	SeverityFilter    []string      `json:"severity_filter,omitempty"` // severity filter for restart
	Phases            []int         `json:"phases,omitempty"`          // selected methodology phases (empty = all)
	ReconMode         string        `json:"recon_mode,omitempty"`      // active or passive reconnaissance
	ScanIntensity     string        `json:"scan_intensity,omitempty"`  // active or passive testing/scanning
	CompanyName       string        `json:"company_name,omitempty"`    // report branding: company name
	LogoPath          string        `json:"logo_path,omitempty"`       // report branding: logo path
	DiscordWebhook    string        `json:"-"`                         // discord webhook (not exposed to API)
	Vulns             []VulnSummary `json:"vulns,omitempty"`
	CurrentPhase      int           `json:"current_phase,omitempty"`
	agent             *agent.Agent
	cancel            context.CancelFunc
	scanDir           string
	sctx              *scanctx.ScanContext // per-instance session state (vulns, notes, terminal, browser)
	events            []WSEvent            // buffered events for replay
	chatCfg           *config.Config       // provider settings for post-scan chat (not exposed)
	chatMessages      []llm.Message        // lightweight post-scan chat history (not exposed)
	mu                sync.RWMutex
	lastSessionTokens int // tracks token count from current session for delta calculation
}

// maxConcurrentInstances removed — replaced by dynamic resource-aware
// admission via resources.CanAdmitScan(). See internal/resources/.

type queueProgress struct {
	ActiveTarget          string
	ActiveScanDir         string
	ActiveScanID          string
	WildcardActiveTarget  string
	WildcardActiveScanDir string
	WildcardActiveScanID  string
	WildcardDiscoveryDone bool
	WildcardSubdomains    []string
	WildcardSubIndex      int
}


// Package web — named constants for the Xalgorix web server.
//
// This file centralises hard-coded numeric literals that were previously
// scattered across server.go and report.go as magic numbers.  Grouping
// them here makes values discoverable, avoids duplication, and provides
// a single place to tune behaviour without hunting through 8000+ lines.
package web

import "time"

// ── Authentication & session ──────────────────────────────────────
// (sessionCookieName / sessionDuration / sessionReaperInterval /
// loginAttemptWindow / loginMaxFailures / loginLockDuration remain in
// server.go next to the code that uses them — they are already named.)

// ── HTTP server lifecycle ─────────────────────────────────────────

// shutdownScanSaveDelay is the pause between receiving a shutdown signal
// and initiating HTTP-server graceful shutdown. It gives running scans
// a chance to persist their queue state before in-flight requests are
// cut off.
const shutdownScanSaveDelay = 2 * time.Second

// shutdownHTTPTimeout is the deadline for completing in-flight HTTP
// requests during graceful shutdown.
const shutdownHTTPTimeout = 5 * time.Second

// autoResumeStartupDelay is how long the auto-resume goroutine waits
// before checking for interrupted scans. It ensures the HTTP server is
// fully initialised so a concurrent scan-start request doesn't race.
const autoResumeStartupDelay = 5 * time.Second

// ── Scan execution ────────────────────────────────────────────────

// subdomainCooldown is the pause between successive subdomain scans in
// a wildcard run. It prevents LLM API rate-limiting and gives the GC
// time to reclaim memory from the previous agent instance.
// NOTE: With concurrent subdomain scanning (P0-3), this cooldown is
// no longer used in the hot path — the LLM semaphore (Layer 1) and
// the maxConcurrentSubdomains worker pool naturally rate-limit.
const subdomainCooldown = 10 * time.Second

// maxConcurrentSubdomains caps how many subdomain scans run in parallel
// within a single wildcard target. The LLM semaphore (Layer 1) and RAM
// admission control (Layer 0) provide additional regulation.
const maxConcurrentSubdomains = 3

// recentScanStaleness is the maximum age of a scan record to be
// considered "recent" when resolving a short scan ID alias.
const recentScanStaleness = 24 * time.Hour

// ── File upload limits ────────────────────────────────────────────

// uploadMaxTargetsBytes is the maximum accepted size for an uploaded
// targets file (ParseMultipartForm memory limit).
const uploadMaxTargetsBytes = 10 << 20 // 10 MiB

// uploadMaxInstructionsBytes is the maximum accepted size for an
// uploaded instructions file.
const uploadMaxInstructionsBytes = 5 << 20 // 5 MiB

// uploadMaxLogoBytes is the maximum accepted size for an uploaded logo
// image.
const uploadMaxLogoBytes = 5 << 20 // 5 MiB

// ── HTTP proxy settings ──────────────────────────────────────────

// proxyDefaultTimeoutSec is the default per-request timeout (in
// seconds) for the HTTP proxy feature when the caller doesn't specify
// one.
const proxyDefaultTimeoutSec = 30

// proxyMaxTimeoutSec is the upper bound on the per-request timeout a
// user can request via the proxy API.
const proxyMaxTimeoutSec = 60

// proxyMaxResponseBodyBytes caps how much of the upstream response body
// is read for display in the WebUI.
const proxyMaxResponseBodyBytes = 500 * 1024 // 500 KiB

// ── External service clients ─────────────────────────────────────

// discordHTTPTimeout is the per-request timeout for Discord webhook
// calls (both simple embed and file-upload variants).
const discordHTTPTimeout = 30 * time.Second

// reportGenerationTimeout is the deadline for the Python PDF-generation
// subprocess. If the script hasn't completed within this time the
// context is cancelled and the process is killed.
const reportGenerationTimeout = 60 * time.Second

// ── Content types ─────────────────────────────────────────────────

// contentTypeJSON is the standard MIME type for JSON responses. Used
// pervasively across HTTP handlers; centralising avoids the repeated
// string literal.
const contentTypeJSON = "application/json"

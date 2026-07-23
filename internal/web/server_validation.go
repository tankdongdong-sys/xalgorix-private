// Package web — input validation helpers for API request payloads.
//
// These are defense-in-depth checks: the global maxBodyMiddleware caps
// raw payload size, but individual handlers should still validate
// semantic constraints (field lengths, allowed values, format, etc.)
// before the data reaches the business logic or LLM layer.
package web

import (
	"fmt"
	"net/http"
	"strings"
)

// ── Constants for validation limits ───────────────────────────────

const (
	maxTargetsPerScan    = 100  // maximum targets in a single scan request
	maxTargetLen         = 2048 // maximum length of a single target string
	maxScanNameLen       = 200  // maximum scan name length
	maxInstructionLen    = 8000 // maximum custom instruction length (feeds into LLM prompt)
	maxChatMessageLen    = 8000 // maximum chat message length
	maxCurlCommandLen    = 8192 // maximum curl command string length
	maxScheduleNameLen   = 200  // maximum schedule name length
	maxInstanceIDSuffix  = 128  // maximum length of an instance ID path segment
	maxDiscordWebhookLen = 256  // maximum Discord webhook URL length
	maxTargetsPerSchedule = 50  // maximum targets in a schedule request
)

// allowedHTTPMethods is the set of HTTP methods the proxy endpoint will
// forward. CONNECT and TRACE are excluded — CONNECT enables tunneling
// (a classic SSRF pivot) and TRACE can reflect sensitive headers.
var allowedHTTPMethods = map[string]bool{
	http.MethodGet:     true,
	http.MethodPost:    true,
	http.MethodPut:     true,
	http.MethodPatch:   true,
	http.MethodDelete:  true,
	http.MethodHead:    true,
	http.MethodOptions: true,
}

// allowedScanModes is the set of valid scan_mode values.
var allowedScanModes = map[string]bool{
	"single":   true,
	"wildcard": true,
	"dast":     true,
}

// allowedIntervals is the set of valid schedule interval values.
// "cron" is also valid when paired with a cron_expr field.
var allowedIntervals = map[string]bool{
	"hourly":  true,
	"daily":   true,
	"weekly":  true,
	"monthly": true,
	"cron":    true,
}

// allowedSeverityLevels is the set of valid severity filter values.
var allowedSeverityLevels = map[string]bool{
	"critical": true,
	"high":     true,
	"medium":   true,
	"low":      true,
	"info":     true,
}

// allowedReconModes is the set of valid recon_mode values.
var allowedReconModes = map[string]bool{
	"active":  true,
	"passive": true,
}

// allowedScanIntensities is the set of valid scan_intensity values.
var allowedScanIntensities = map[string]bool{
	"active":  true,
	"passive": true,
	"":        true, // default/empty is allowed
}

// ── Validation helpers ────────────────────────────────────────────

// validateTargets checks target slice count and individual length.
func validateTargets(targets []string, maxCount int) string {
	if len(targets) > maxCount {
		return fmt.Sprintf("too many targets (max %d, got %d)", maxCount, len(targets))
	}
	for i, t := range targets {
		t = strings.TrimSpace(t)
		if t == "" {
			return fmt.Sprintf("target %d is empty", i+1)
		}
		if len(t) > maxTargetLen {
			return fmt.Sprintf("target %d exceeds maximum length (%d chars)", i+1, maxTargetLen)
		}
	}
	return ""
}

// validateSeverityFilter checks that all severity values are known.
func validateSeverityFilter(levels []string) string {
	for _, l := range levels {
		if !allowedSeverityLevels[strings.ToLower(l)] {
			return fmt.Sprintf("unknown severity level %q", l)
		}
	}
	return ""
}

// validateDiscordWebhook checks that the webhook URL looks like a
// Discord webhook (starts with https://discord.com or https://discordapp.com).
func validateDiscordWebhook(url string) string {
	if url == "" {
		return ""
	}
	if len(url) > maxDiscordWebhookLen {
		return "discord webhook URL too long"
	}
	lower := strings.ToLower(url)
	if !strings.HasPrefix(lower, "https://discord.com/api/webhooks/") &&
		!strings.HasPrefix(lower, "https://discordapp.com/api/webhooks/") {
		return "discord webhook URL must be a valid Discord webhook (https://discord.com/api/webhooks/...)"
	}
	return ""
}

// validateInstanceID checks that an instance ID extracted from the URL
// path is a reasonable slug (alphanumeric, dashes, underscores, dots).
// This prevents path traversal or injection via malformed IDs.
func validateInstanceID(id string) string {
	if id == "" {
		return "instance ID required"
	}
	if len(id) > maxInstanceIDSuffix {
		return "instance ID too long"
	}
	for _, r := range id {
		if !isSlugRune(r) {
			return fmt.Sprintf("instance ID contains invalid character %q", r)
		}
	}
	return ""
}

// isSlugRune returns true for characters allowed in instance IDs.
func isSlugRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
		(r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.'
}

// validationError writes a 400 response with the validation message.
func validationError(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", contentTypeJSON)
	w.WriteHeader(http.StatusBadRequest)
	// Intentionally using a generic envelope — we don't want to leak
	// internal field names or structure in error responses.
	_, _ = fmt.Fprintf(w, `{"error":"validation failed: %s"}`, msg)
}

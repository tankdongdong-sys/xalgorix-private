package agent

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// ── S1-4: Tool Output Validation ──────────────────────────────────────────────
//
// Problem: terminal_execute puts all results — including failures like command
// not found, timeouts, and permission denied — into Result.Output with
// Success=true and Error="". The LLM cannot distinguish a successful scan from
// a failed command, and the tool cache stores failed results.
//
// Solution: ValidateToolOutput inspects tool output for common failure patterns
// and returns a structured validation result. This is used by:
//   - formatToolResult (agent_utils.go): annotates failures for the LLM
//   - ToolCache.Put (tool_cache.go): skips caching failed results

// OutputValidation describes the result of validating a tool's output.
type OutputValidation struct {
	IsFailure   bool   // true if the output indicates a clear failure
	FailureType string // "command_not_found", "timeout", "permission_denied", "cancelled", "blocked", "error"
	FailureHint string // human-readable suggestion for the LLM
}

// exitCodeRe matches "[exit code: N]" at the end of terminal output.
var exitCodeRe = regexp.MustCompile(`\[exit code: (\d+)\]`)

// ValidateToolOutput inspects a tool result for common failure patterns.
func ValidateToolOutput(toolName string, result tools.Result) OutputValidation {
	// Check Result.Error first — if there's an explicit error, that's a failure.
	if result.Error != "" {
		return OutputValidation{
			IsFailure:   true,
			FailureType: "error",
			FailureHint: getToolSuggestion(toolName, result.Error),
		}
	}

	output := result.Output
	if output == "" {
		// Empty output with no error — not necessarily a failure.
		return OutputValidation{IsFailure: false}
	}

	// For terminal_execute, check output for failure patterns.
	if toolName == "terminal_execute" {
		lower := strings.ToLower(output)

		// 1. Command not found (exit code 127 or text pattern).
		if isCommandNotFound(output) {
			return OutputValidation{
				IsFailure:   true,
				FailureType: "command_not_found",
				FailureHint: "The command was not found. Try a different tool or install the missing package.",
			}
		}

		// 2. Timeout — always a failure.
		if strings.Contains(output, "[TIMEOUT]") {
			return OutputValidation{
				IsFailure:   true,
				FailureType: "timeout",
				FailureHint: "Command timed out. Use more targeted parameters (shorter port ranges, fewer threads, smaller wordlists).",
			}
		}

		// 3. Command cancelled.
		if strings.Contains(output, "Command cancelled") || strings.Contains(output, "[CANCELLED]") {
			return OutputValidation{
				IsFailure:   true,
				FailureType: "cancelled",
				FailureHint: "Command was cancelled (agent stopped or resource limit hit).",
			}
		}

		// 4. Blocked command — always a failure.
		if strings.HasPrefix(output, "[BLOCKED]") {
			return OutputValidation{
				IsFailure:   true,
				FailureType: "blocked",
				FailureHint: "Command was blocked by safety policy. Use a different approach.",
			}
		}

		// 5. Permission denied (exit code 126 or when it's the primary content).
		if strings.Contains(lower, "permission denied") {
			if hasExitCode(output, 126) || isShortOutput(output) {
				return OutputValidation{
					IsFailure:   true,
					FailureType: "permission_denied",
					FailureHint: "Permission denied. Try with elevated privileges or a different method.",
				}
			}
		}

		// Note: We do NOT flag general non-zero exit codes as failures because
		// many security tools (nmap, gobuster, etc.) return non-zero even when
		// producing useful output with findings. Only specific exit codes
		// (126=permission, 127=not found) are treated as clear failures.
	}

	return OutputValidation{IsFailure: false}
}

// isCommandNotFound detects "command not found" patterns in tool output.
// Replicated here to avoid cross-package dependency on terminal package.
func isCommandNotFound(output string) bool {
	lower := strings.ToLower(output)
	return strings.Contains(lower, "command not found") ||
		strings.Contains(lower, "no such file or directory") ||
		strings.Contains(lower, "not found in") ||
		strings.Contains(lower, ": not found")
}

// hasExitCode checks if the output contains "[exit code: N]" matching the given code.
func hasExitCode(output string, code int) bool {
	matches := exitCodeRe.FindStringSubmatch(output)
	if len(matches) < 2 {
		return false
	}
	n, err := strconv.Atoi(matches[1])
	return err == nil && n == code
}

// isShortOutput returns true if the output is very short (likely just an error
// message, not real data from a successful scan).
func isShortOutput(output string) bool {
	return len(strings.TrimSpace(output)) < 200
}

// FormatValidationFailure produces a clear failure annotation for the LLM.
func FormatValidationFailure(toolName string, validation OutputValidation, output string) string {
	msg := fmt.Sprintf("Tool '%s' FAILED (%s):\n%s\n", toolName, validation.FailureType, output)
	if validation.FailureHint != "" {
		msg += fmt.Sprintf("→ %s\n", validation.FailureHint)
	}
	return msg
}

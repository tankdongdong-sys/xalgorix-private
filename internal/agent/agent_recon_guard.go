// Package agent provides the core agent loop.
package agent

import (
	"net/url"
	"strings"
)

func (a *Agent) SetDiscoveryMode(enabled bool) {
	a.discoveryMode = enabled
	a.refreshPassiveReconGuard()
}

// SetPhaseRestrictions configures the selected methodology phases for policy hooks.
// An empty slice means the full methodology is allowed.
func (a *Agent) SetPhaseRestrictions(phases []int) {
	a.allowedPhases = append([]int(nil), phases...)
	a.refreshPassiveReconGuard()
}

const (
	activityModeActive  = "active"
	activityModePassive = "passive"

	passiveReconMinLookups      = 2
	passiveReconMinSourceKinds  = 2
	passiveReconFallbackLookups = 3
)

// SetActivityPolicy configures passive/active access controls for recon and testing.
func (a *Agent) SetActivityPolicy(reconMode, scanIntensity string, targets []string) {
	a.reconMode = normalizeActivityMode(reconMode)
	a.scanIntensity = normalizeActivityMode(scanIntensity)
	if a.scanIntensity == activityModePassive {
		a.reconMode = activityModePassive
	}
	a.activityHosts = normalizeActivityHosts(targets)
	a.refreshPassiveReconGuard()
}

func (a *Agent) shouldUsePassiveReconGuard() bool {
	return normalizeActivityMode(a.reconMode) == activityModePassive &&
		normalizeActivityMode(a.scanIntensity) == activityModeActive &&
		!a.discoveryMode &&
		!isReconReportOnlyPhaseSelection(a.allowedPhases)
}

func (a *Agent) refreshPassiveReconGuard() {
	if a.shouldUsePassiveReconGuard() {
		a.passiveReconGuardActive = !a.passiveReconGuardDone
	} else {
		a.passiveReconGuardActive = false
	}
	a.syncPassiveReconGuardState()
}

func (a *Agent) resetPassiveReconGuardForRun() {
	a.passiveReconGuardDone = false
	a.passiveReconPassiveLookups = 0
	a.passiveReconBlockedActive = 0
	a.passiveReconSourceKeys = make(map[string]bool)
	a.refreshPassiveReconGuard()
}

func (a *Agent) syncPassiveReconGuardState() {
	if a.state == nil {
		return
	}
	a.state.PassiveReconGuardActive = a.passiveReconGuardActive
	a.state.PassiveReconPassiveLookups = a.passiveReconPassiveLookups
	a.state.PassiveReconBlockedActive = a.passiveReconBlockedActive
}

func (a *Agent) recordPassiveReconLookup(toolName string, toolArgs map[string]string) {
	if !a.passiveReconGuardActive {
		return
	}
	if a.passiveReconSourceKeys == nil {
		a.passiveReconSourceKeys = make(map[string]bool)
	}
	a.passiveReconPassiveLookups++
	a.passiveReconSourceKeys[classifyPassiveReconSource(toolName, toolArgs)] = true
	a.syncPassiveReconGuardState()
}

func (a *Agent) recordPassiveReconBlock() {
	if !a.passiveReconGuardActive {
		return
	}
	a.passiveReconBlockedActive++
	a.syncPassiveReconGuardState()
}

func (a *Agent) finishPassiveReconGuard() {
	a.passiveReconGuardActive = false
	a.passiveReconGuardDone = true
	a.syncPassiveReconGuardState()
}

func (a *Agent) maybeCompletePassiveReconGuardAtIterationStart(iter int) string {
	if !a.passiveReconGuardActive || !a.shouldUsePassiveReconGuard() || iter == 0 || !a.passiveReconGuardSatisfied() {
		return ""
	}
	a.finishPassiveReconGuard()
	return "Passive reconnaissance guard complete: passive evidence has been collected. Active testing is now allowed because scan intensity is active."
}

func (a *Agent) passiveReconGuardSatisfied() bool {
	if a.passiveReconPassiveLookups < passiveReconMinLookups {
		return false
	}
	if len(a.passiveReconSourceKeys) >= passiveReconMinSourceKinds {
		return true
	}
	return a.passiveReconPassiveLookups >= passiveReconFallbackLookups
}

func classifyPassiveReconSource(toolName string, toolArgs map[string]string) string {
	combined := strings.ToLower(toolName)
	for _, value := range toolArgs {
		combined += " " + strings.ToLower(value)
	}
	switch {
	case isAllowedLocalArtifactAnalysis(strings.ToLower(toolName), toolArgs):
		return "local_artifact"
	case strings.Contains(combined, "crt.sh") ||
		strings.Contains(combined, "certspotter") ||
		strings.Contains(combined, "certificate transparency") ||
		strings.Contains(combined, "ct log") ||
		strings.Contains(combined, "certstream"):
		return "certificate_transparency"
	case strings.Contains(combined, "web.archive.org") ||
		strings.Contains(combined, "wayback") ||
		strings.Contains(combined, "urlscan") ||
		strings.Contains(combined, "commoncrawl"):
		return "public_archive"
	case strings.Contains(combined, "shodan") ||
		strings.Contains(combined, "censys") ||
		strings.Contains(combined, "securitytrails") ||
		strings.Contains(combined, "virustotal") ||
		strings.Contains(combined, "alienvault") ||
		strings.Contains(combined, "binaryedge") ||
		strings.Contains(combined, "fofa") ||
		strings.Contains(combined, "zoomeye"):
		return "third_party_intel"
	case strings.Contains(combined, "whois") || strings.Contains(combined, "rdap"):
		return "registry"
	case strings.Contains(combined, "dig ") ||
		strings.Contains(combined, "nslookup") ||
		strings.Contains(combined, "dnsdumpster") ||
		strings.Contains(combined, "dnsx"):
		return "dns_records"
	case strings.Contains(combined, "github.com") ||
		strings.Contains(combined, "gitlab.com") ||
		strings.Contains(combined, "sourcegraph") ||
		strings.Contains(combined, "grep.app"):
		return "source_code"
	case strings.EqualFold(toolName, "web_search"):
		return "web_search"
	default:
		return "passive_lookup"
	}
}

func normalizeActivityMode(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case activityModePassive:
		return activityModePassive
	default:
		return activityModeActive
	}
}

func normalizeActivityHosts(targets []string) []string {
	seen := make(map[string]bool)
	var hosts []string
	var add func(string)
	add = func(host string) {
		host = strings.ToLower(strings.TrimSpace(host))
		host = strings.TrimPrefix(host, "*.")
		host = strings.TrimPrefix(host, ".")
		host = strings.TrimSuffix(host, ".")
		if host == "" || seen[host] {
			return
		}
		seen[host] = true
		hosts = append(hosts, host)
		if strings.HasPrefix(host, "www.") {
			add(strings.TrimPrefix(host, "www."))
		}
		parts := strings.Split(host, ".")
		if len(parts) >= 2 {
			add(strings.Join(parts[len(parts)-2:], "."))
		}
	}
	for _, target := range targets {
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}
		if strings.Contains(target, "://") {
			if parsed, err := url.Parse(target); err == nil && parsed.Hostname() != "" {
				add(parsed.Hostname())
				continue
			}
		}
		raw := strings.TrimPrefix(target, "http://")
		raw = strings.TrimPrefix(raw, "https://")
		raw = strings.Split(raw, "/")[0]
		raw = strings.Split(raw, "?")[0]
		raw = strings.Split(raw, "#")[0]
		if strings.Contains(raw, ":") {
			if parsed, err := url.Parse("//" + raw); err == nil && parsed.Hostname() != "" {
				raw = parsed.Hostname()
			}
		}
		add(raw)
	}
	return hosts
}

func isReconReportOnlyPhaseSelection(phases []int) bool {
	if len(phases) == 0 {
		return false
	}
	for _, phase := range phases {
		if phase != 1 && phase != 22 {
			return false
		}
	}
	return true
}

// stripThink removes <think>...</think> blocks from the response.
func stripThink(s string) string {
	return thinkRegex.ReplaceAllString(s, "")
}


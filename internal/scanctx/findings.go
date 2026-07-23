// Package scanctx — findings.go
// S5-1: Inter-tool shared scan state.
// S5-2: Improved context digest with delta support, prioritization, and byte cap.
//
// Findings is a thread-safe store for structured scan discoveries that are
// accumulated across tool executions within a single scan session. Tools and
// hooks write discoveries (open ports, hosts, tech stack, paths, endpoints);
// the agent loop reads a consolidated digest periodically to remind the LLM
// of accumulated knowledge without re-running commands.
package scanctx

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// maxDigestBytes is the byte-size ceiling for Digest() and DigestSince()
// output. Sections are added in priority order; if the ceiling is reached,
// remaining sections are truncated. This prevents the digest from consuming
// too many tokens in the conversation (S5-2).
const maxDigestBytes = 4096

// Findings holds structured discoveries shared across tools in a scan session.
// All methods are goroutine-safe.
type Findings struct {
	mu        sync.RWMutex
	ports     map[int]string  // port number → detected service (e.g. 22→"ssh")
	hosts     map[string]bool // discovered hosts/subdomains
	techs     map[string]bool // detected technologies (php, nodejs, java, ...)
	paths     map[string]bool // discovered URL paths
	endpoints map[string]bool // live HTTP endpoints (scheme://host:port)
	waf       string          // detected WAF/proxy name (empty = none)
}

// NewFindings creates an empty Findings store.
func NewFindings() *Findings {
	return &Findings{
		ports:     make(map[int]string),
		hosts:     make(map[string]bool),
		techs:     make(map[string]bool),
		paths:     make(map[string]bool),
		endpoints: make(map[string]bool),
	}
}

// ── Ports ────────────────────────────────────────────────────────────────────

// AddPort records an open port with its detected service.
// If the port is already known, the service name is updated only if the new
// value is non-empty and more specific than the existing one.
func (f *Findings) AddPort(port int, service string) {
	if port <= 0 || port > 65535 {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	existing := f.ports[port]
	if existing == "" || (service != "" && len(service) > len(existing)) {
		f.ports[port] = service
	}
}

// Ports returns a sorted slice of (port, service) pairs.
func (f *Findings) Ports() []PortInfo {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]PortInfo, 0, len(f.ports))
	for p, s := range f.ports {
		out = append(out, PortInfo{Port: p, Service: s})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

// PortInfo pairs a port number with its detected service.
type PortInfo struct {
	Port    int
	Service string
}

// ── Hosts ────────────────────────────────────────────────────────────────────

// AddHost records a discovered host or subdomain. Returns true if newly added.
func (f *Findings) AddHost(host string) bool {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "" {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hosts[host] {
		return false
	}
	f.hosts[host] = true
	return true
}

// Hosts returns a sorted slice of discovered hosts.
func (f *Findings) Hosts() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]string, 0, len(f.hosts))
	for h := range f.hosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// ── Technologies ─────────────────────────────────────────────────────────────

// AddTech records a detected technology. Returns true if newly added.
func (f *Findings) AddTech(tech string) bool {
	tech = strings.TrimSpace(strings.ToLower(tech))
	if tech == "" {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.techs[tech] {
		return false
	}
	f.techs[tech] = true
	return true
}

// Techs returns a sorted slice of detected technologies.
func (f *Findings) Techs() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]string, 0, len(f.techs))
	for t := range f.techs {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// ── Paths ────────────────────────────────────────────────────────────────────

// AddPath records a discovered URL path. Returns true if newly added.
func (f *Findings) AddPath(path string) bool {
	path = strings.TrimSpace(path)
	if path == "" {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.paths[path] {
		return false
	}
	f.paths[path] = true
	return true
}

// Paths returns a sorted slice of discovered paths.
func (f *Findings) Paths() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]string, 0, len(f.paths))
	for p := range f.paths {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// ── Endpoints ────────────────────────────────────────────────────────────────

// AddEndpoint records a live HTTP endpoint (e.g. "http://target:8080").
// Returns true if newly added.
func (f *Findings) AddEndpoint(ep string) bool {
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.endpoints[ep] {
		return false
	}
	f.endpoints[ep] = true
	return true
}

// Endpoints returns a sorted slice of live HTTP endpoints.
func (f *Findings) Endpoints() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]string, 0, len(f.endpoints))
	for e := range f.endpoints {
		out = append(out, e)
	}
	sort.Strings(out)
	return out
}

// ── WAF ──────────────────────────────────────────────────────────────────────

// SetWAF records the detected WAF/proxy name.
func (f *Findings) SetWAF(name string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.waf = name
}

// WAF returns the detected WAF name (empty if none).
func (f *Findings) WAF() string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.waf
}

// ── Digest ───────────────────────────────────────────────────────────────────

// HasFindings reports whether any findings have been recorded.
func (f *Findings) HasFindings() bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.ports) > 0 || len(f.hosts) > 0 || len(f.techs) > 0 ||
		len(f.paths) > 0 || len(f.endpoints) > 0 || f.waf != ""
}

// NewSince returns the count of new findings since the given snapshot.
// Used to determine if a digest injection is worthwhile.
// S5-2: includes WAF change detection.
func (f *Findings) NewSince(snapshot FindingsSnapshot) int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	count := 0
	for p := range f.ports {
		if !snapshot.ports[p] {
			count++
		}
	}
	for h := range f.hosts {
		if !snapshot.hosts[h] {
			count++
		}
	}
	for t := range f.techs {
		if !snapshot.techs[t] {
			count++
		}
	}
	for p := range f.paths {
		if !snapshot.paths[p] {
			count++
		}
	}
	for e := range f.endpoints {
		if !snapshot.endpoints[e] {
			count++
		}
	}
	if f.waf != "" && f.waf != snapshot.waf {
		count++
	}
	return count
}

// FindingsSnapshot is a point-in-time snapshot for delta detection.
// S5-2: includes WAF so NewSince can detect WAF changes.
type FindingsSnapshot struct {
	ports     map[int]bool
	hosts     map[string]bool
	techs     map[string]bool
	paths     map[string]bool
	endpoints map[string]bool
	waf       string
}

// Snapshot captures current state for later delta comparison.
func (f *Findings) Snapshot() FindingsSnapshot {
	f.mu.RLock()
	defer f.mu.RUnlock()
	s := FindingsSnapshot{
		ports:     make(map[int]bool, len(f.ports)),
		hosts:     make(map[string]bool, len(f.hosts)),
		techs:     make(map[string]bool, len(f.techs)),
		paths:     make(map[string]bool, len(f.paths)),
		endpoints: make(map[string]bool, len(f.endpoints)),
		waf:       f.waf,
	}
	for p := range f.ports {
		s.ports[p] = true
	}
	for h := range f.hosts {
		s.hosts[h] = true
	}
	for t := range f.techs {
		s.techs[t] = true
	}
	for p := range f.paths {
		s.paths[p] = true
	}
	for e := range f.endpoints {
		s.endpoints[e] = true
	}
	return s
}

// Digest returns a human-readable summary of all accumulated findings.
// This is injected into the conversation to give the LLM a consolidated view
// of discovered attack surface without re-running tools.
//
// S5-2: Sections are now ordered by operational priority (WAF → techs →
// endpoints → ports → hosts → paths) so the most actionable information
// appears first. A byte-size ceiling (maxDigestBytes) prevents the digest
// from consuming excessive context tokens.
func (f *Findings) Digest() string {
	f.mu.RLock()
	defer f.mu.RUnlock()

	var b strings.Builder

	// Helper to check remaining byte budget
	budget := func() bool { return b.Len() < maxDigestBytes }

	// ── Priority 1: WAF (critical tactical info — changes entire approach) ──
	if f.waf != "" && budget() {
		b.WriteString(fmt.Sprintf("WAF/PROXY: %s\n", f.waf))
	}

	// ── Priority 2: Tech stack (determines which skills/payloads to use) ──
	if len(f.techs) > 0 && budget() {
		b.WriteString("TECH STACK:\n  ")
		techs := make([]string, 0, len(f.techs))
		for t := range f.techs {
			techs = append(techs, t)
		}
		sort.Strings(techs)
		b.WriteString(strings.Join(techs, ", "))
		b.WriteString("\n")
	}

	// ── Priority 3: Live endpoints (attack surface — where to test) ──
	if len(f.endpoints) > 0 && budget() {
		b.WriteString("LIVE ENDPOINTS:\n")
		eps := make([]string, 0, len(f.endpoints))
		for e := range f.endpoints {
			eps = append(eps, e)
		}
		sort.Strings(eps)
		maxShow := 30
		if len(eps) > maxShow {
			b.WriteString(fmt.Sprintf("  (showing %d of %d)\n", maxShow, len(eps)))
			eps = eps[:maxShow]
		}
		for _, e := range eps {
			if !budget() {
				break
			}
			b.WriteString(fmt.Sprintf("  %s\n", e))
		}
	}

	// ── Priority 4: Open ports (service inventory) ──
	if len(f.ports) > 0 && budget() {
		b.WriteString("OPEN PORTS:\n")
		ports := make([]int, 0, len(f.ports))
		for p := range f.ports {
			ports = append(ports, p)
		}
		sort.Ints(ports)
		for _, p := range ports {
			if !budget() {
				break
			}
			svc := f.ports[p]
			if svc != "" {
				b.WriteString(fmt.Sprintf("  %d/%s\n", p, svc))
			} else {
				b.WriteString(fmt.Sprintf("  %d/open\n", p))
			}
		}
	}

	// ── Priority 5: Discovered hosts (supplementary intel) ──
	if len(f.hosts) > 0 && budget() {
		b.WriteString("DISCOVERED HOSTS:\n")
		hosts := make([]string, 0, len(f.hosts))
		for h := range f.hosts {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
		maxShow := 50
		if len(hosts) > maxShow {
			b.WriteString(fmt.Sprintf("  (showing %d of %d)\n", maxShow, len(hosts)))
			hosts = hosts[:maxShow]
		}
		for _, h := range hosts {
			if !budget() {
				break
			}
			b.WriteString(fmt.Sprintf("  %s\n", h))
		}
	}

	// ── Priority 6: Discovered paths (lowest per-item value) ──
	if len(f.paths) > 0 && budget() {
		b.WriteString("DISCOVERED PATHS:\n")
		paths := make([]string, 0, len(f.paths))
		for p := range f.paths {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		maxShow := 30
		if len(paths) > maxShow {
			b.WriteString(fmt.Sprintf("  (showing %d of %d)\n", maxShow, len(paths)))
			paths = paths[:maxShow]
		}
		for _, p := range paths {
			if !budget() {
				break
			}
			b.WriteString(fmt.Sprintf("  %s\n", p))
		}
	}

	if !budget() {
		b.WriteString("... [digest truncated to stay within context budget]\n")
	}

	return b.String()
}

// DigestSince returns a human-readable summary of ONLY the findings that
// were added since the given snapshot. This produces a smaller, more focused
// digest that's cheaper to inject into the conversation (S5-2).
//
// If no new findings exist since the snapshot, returns an empty string.
// Uses the same priority ordering as Digest() and respects the same byte cap.
func (f *Findings) DigestSince(snapshot FindingsSnapshot) string {
	f.mu.RLock()
	defer f.mu.RUnlock()

	var b strings.Builder
	budget := func() bool { return b.Len() < maxDigestBytes }

	// ── WAF (if changed) ──
	if f.waf != "" && f.waf != snapshot.waf && budget() {
		b.WriteString(fmt.Sprintf("NEW WAF/PROXY: %s\n", f.waf))
	}

	// ── New techs ──
	newTechs := make([]string, 0)
	for t := range f.techs {
		if !snapshot.techs[t] {
			newTechs = append(newTechs, t)
		}
	}
	if len(newTechs) > 0 && budget() {
		sort.Strings(newTechs)
		b.WriteString("NEW TECH: ")
		b.WriteString(strings.Join(newTechs, ", "))
		b.WriteString("\n")
	}

	// ── New endpoints ──
	newEps := make([]string, 0)
	for e := range f.endpoints {
		if !snapshot.endpoints[e] {
			newEps = append(newEps, e)
		}
	}
	if len(newEps) > 0 && budget() {
		sort.Strings(newEps)
		maxShow := 20
		b.WriteString(fmt.Sprintf("NEW ENDPOINTS (%d):\n", len(newEps)))
		if len(newEps) > maxShow {
			newEps = newEps[:maxShow]
		}
		for _, e := range newEps {
			if !budget() {
				break
			}
			b.WriteString(fmt.Sprintf("  %s\n", e))
		}
	}

	// ── New ports ──
	newPorts := make([]int, 0)
	for p := range f.ports {
		if !snapshot.ports[p] {
			newPorts = append(newPorts, p)
		}
	}
	if len(newPorts) > 0 && budget() {
		sort.Ints(newPorts)
		b.WriteString("NEW PORTS:\n")
		for _, p := range newPorts {
			if !budget() {
				break
			}
			svc := f.ports[p]
			if svc != "" {
				b.WriteString(fmt.Sprintf("  %d/%s\n", p, svc))
			} else {
				b.WriteString(fmt.Sprintf("  %d/open\n", p))
			}
		}
	}

	// ── New hosts ──
	newHosts := make([]string, 0)
	for h := range f.hosts {
		if !snapshot.hosts[h] {
			newHosts = append(newHosts, h)
		}
	}
	if len(newHosts) > 0 && budget() {
		sort.Strings(newHosts)
		maxShow := 30
		b.WriteString(fmt.Sprintf("NEW HOSTS (%d):\n", len(newHosts)))
		if len(newHosts) > maxShow {
			newHosts = newHosts[:maxShow]
		}
		for _, h := range newHosts {
			if !budget() {
				break
			}
			b.WriteString(fmt.Sprintf("  %s\n", h))
		}
	}

	// ── New paths ──
	newPaths := make([]string, 0)
	for p := range f.paths {
		if !snapshot.paths[p] {
			newPaths = append(newPaths, p)
		}
	}
	if len(newPaths) > 0 && budget() {
		sort.Strings(newPaths)
		maxShow := 20
		b.WriteString(fmt.Sprintf("NEW PATHS (%d):\n", len(newPaths)))
		if len(newPaths) > maxShow {
			newPaths = newPaths[:maxShow]
		}
		for _, p := range newPaths {
			if !budget() {
				break
			}
			b.WriteString(fmt.Sprintf("  %s\n", p))
		}
	}

	return b.String()
}

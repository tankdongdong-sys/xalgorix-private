// Package agent — tool_cache.go
// S1-3: Tool result caching.
//
// ToolCache stores results of idempotent, read-only tool calls so the agent
// does not waste time re-executing identical commands the LLM has already run.
// Only safe-to-cache tools are cached (recon commands, web search); stateful
// or destructive tools pass through uncached.
package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// cacheTTL is how long a cached result stays valid.
const cacheTTL = 30 * time.Minute

// cacheMaxEntries bounds the cache to prevent unbounded memory growth in
// ultra-long scans.
const cacheMaxEntries = 500

// cacheEntry holds a cached tool result with an expiration timestamp.
type cacheEntry struct {
	result    tools.Result
	expiresAt time.Time
}

// ToolCache provides TTL-based caching for idempotent tool calls.
type ToolCache struct {
	mu      sync.RWMutex
	entries map[string]cacheEntry
	hits    int
	misses  int
}

// NewToolCache creates an empty tool result cache.
func NewToolCache() *ToolCache {
	return &ToolCache{
		entries: make(map[string]cacheEntry),
	}
}

// cacheKey generates a deterministic hash from tool name + sorted args.
func cacheKey(toolName string, args map[string]string) string {
	// Sort keys for deterministic hashing
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	b.WriteString(toolName)
	b.WriteByte('|')
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(args[k])
		b.WriteByte(';')
	}

	h := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(h[:])
}

// isCacheable determines whether a tool call is safe to cache.
// Only read-only, idempotent operations are cached.
func isCacheable(toolName string, args map[string]string) bool {
	switch toolName {
	case "web_search", "vuln_match":
		return true // always read-only

	case "read_skill":
		return true // reading a skill file is idempotent

	case "python_action":
		// Cache python_action when the code is deterministic (no POST,
		// no state mutation). This prevents the agent from re-running
		// identical Python scripts against the same endpoint dozens of
		// times after context pruning erases its memory.
		code := strings.ToLower(args["code"])
		if code == "" || len(code) < 20 {
			return false
		}
		// Never cache scripts that modify state or perform writes
		destructivePatterns := []string{
			"requests.post", "requests.put", "requests.delete", "requests.patch",
			"requests.delete(", "subprocess", "os.system", "os.remove",
			"open(", "shutil", "os.unlink",
		}
		for _, p := range destructivePatterns {
			if strings.Contains(code, p) {
				return false
			}
		}
		return true

	case "terminal_execute":
		// Only cache specific read-only recon commands.
		// Commands that modify state (sqlmap, ffuf, gobuster, etc.)
		// or produce time-dependent results are NOT cached.
		cmd := strings.ToLower(strings.TrimSpace(args["command"]))
		if cmd == "" {
			return false
		}

		// Never cache commands that could modify state
		destructivePatterns := []string{
			"sqlmap", "ffuf", "gobuster", "dirsearch", "feroxbuster",
			"hydra", "medusa", "ncrack", "john", "hashcat",
			"exploit", "msfconsole", "metasploit",
			"rm ", "mv ", "cp ", "chmod", "chown",
			"wget ", "curl -x post", "curl -x put", "curl -x delete",
			"> ", ">>",
			"git ", "pip install", "apt install", "npm install",
		}
		for _, p := range destructivePatterns {
			if strings.Contains(cmd, p) {
				return false
			}
		}

		// Cache known idempotent recon tools
		cacheableCmds := []string{
			"nmap", "naabu", "masscan",
			"httpx", "subfinder", "dnsx", "amass",
			"whatweb", "wappalyzer", "wafw00f",
			"dig", "nslookup", "host ",
			"katana",
		}
		for _, c := range cacheableCmds {
			if strings.Contains(cmd, c) {
				return true
			}
		}

		// Cache curl GET requests (no -X POST/PUT/DELETE, no -d/--data)
		if strings.HasPrefix(cmd, "curl") || strings.Contains(cmd, "curl ") {
			if !strings.Contains(cmd, " -x post") &&
				!strings.Contains(cmd, " -x put") &&
				!strings.Contains(cmd, " -x delete") &&
				!strings.Contains(cmd, " -x patch") &&
				!strings.Contains(cmd, " -d ") &&
				!strings.Contains(cmd, "--data") &&
				!strings.Contains(cmd, "--data-raw") {
				return true
			}
		}

		return false

	case "http_request": // tool registered as "http_request" (NOT "httpclient")
		// Cache HTTP GET requests only
		method := strings.ToUpper(args["method"])
		if method == "" || method == "GET" || method == "HEAD" {
			return true
		}
		return false

	default:
		return false
	}
}

// Get retrieves a cached result if present and not expired.
// Returns the result and true on hit, zero value and false on miss.
func (c *ToolCache) Get(toolName string, args map[string]string) (tools.Result, bool) {
	if !isCacheable(toolName, args) {
		return tools.Result{}, false
	}

	key := cacheKey(toolName, args)

	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()

	if !ok {
		c.mu.Lock()
		c.misses++
		c.mu.Unlock()
		return tools.Result{}, false
	}

	if time.Now().After(entry.expiresAt) {
		c.mu.Lock()
		delete(c.entries, key)
		c.misses++
		c.mu.Unlock()
		return tools.Result{}, false
	}

	c.mu.Lock()
	c.hits++
	c.mu.Unlock()

	// Return a copy with a cache marker
	result := entry.result
	if result.Output != "" {
		result.Output = "[CACHED — identical command already executed]\n" + result.Output
	}
	return result, true
}

// Put stores a tool result in the cache if the tool is cacheable.
func (c *ToolCache) Put(toolName string, args map[string]string, result tools.Result) {
	if !isCacheable(toolName, args) {
		return
	}
	// Don't cache errors or empty results
	if !result.Success && result.Error != "" {
		return
	}
	if result.Output == "" && result.Error == "" {
		return
	}
	// S1-4: Don't cache failed tool outputs (command not found, timeout,
	// permission denied, etc.). terminal_execute puts these in Result.Output
	// with Success=true, so the checks above don't catch them.
	if validation := ValidateToolOutput(toolName, result); validation.IsFailure {
		return
	}

	key := cacheKey(toolName, args)

	c.mu.Lock()
	defer c.mu.Unlock()

	// Evict oldest entries if at capacity
	if len(c.entries) >= cacheMaxEntries {
		var oldestKey string
		var oldestTime time.Time
		for k, e := range c.entries {
			if oldestKey == "" || e.expiresAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = e.expiresAt
			}
		}
		delete(c.entries, oldestKey)
	}

	c.entries[key] = cacheEntry{
		result:    result,
		expiresAt: time.Now().Add(cacheTTL),
	}
}

// Stats returns (hits, misses) for observability.
func (c *ToolCache) Stats() (hits, misses int) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.hits, c.misses
}

// Reset clears all cached entries (e.g. when a scan starts/resumes).
func (c *ToolCache) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = make(map[string]cacheEntry)
	c.hits = 0
	c.misses = 0
}

// CacheStatsMsg returns a human-readable cache stats string.
func (c *ToolCache) CacheStatsMsg() string {
	hits, misses := c.Stats()
	total := hits + misses
	if total == 0 {
		return "tool cache: 0 calls"
	}
	rate := float64(hits) / float64(total) * 100
	return fmt.Sprintf("tool cache: %d hits / %d misses (%.0f%% hit rate)", hits, misses, rate)
}

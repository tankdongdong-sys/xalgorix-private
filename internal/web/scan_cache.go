// Package web — scan index cache.
//
// findAllScans() previously walked the entire dataDir on every API call
// (status poll, findings summary, search, stats, compare). This file
// introduces a lightweight in-memory cache with TTL expiry so that
// repeated reads within a short window avoid disk I/O entirely.
//
// Cache invalidation is triggered by saveScanRecordTo() whenever a scan
// record is written, and by an explicit InvalidateScanCache() method
// for callers that delete or rename scan directories.
package web

import (
	"os"
	"path/filepath"
	"io/fs"
	"encoding/json"
	"sync"
	"time"
)

// scanCacheTTL is how long a cached scan listing remains valid before
// the next findAllScans call falls back to a full disk walk.
const scanCacheTTL = 3 * time.Second

// scanIndexCache holds a cached snapshot of all scan entries.
type scanIndexCache struct {
	mu       sync.RWMutex
	entries  []scanEntry
	expiry   time.Time
}

// invalidate marks the cache as stale so the next findAllScans call
// rebuilds from disk.
func (c *scanIndexCache) invalidate() {
	c.mu.Lock()
	c.expiry = time.Time{} // zero value → always expired
	c.mu.Unlock()
}

// get returns the cached entries if they are still fresh, or nil
// to signal that the caller should rebuild from disk.
func (c *scanIndexCache) get() []scanEntry {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.entries) == 0 || time.Now().After(c.expiry) {
		return nil
	}
	return c.entries
}

// set stores a fresh snapshot with a new expiry.
func (c *scanIndexCache) set(entries []scanEntry) {
	c.mu.Lock()
	c.entries = entries
	c.expiry = time.Now().Add(scanCacheTTL)
	c.mu.Unlock()
}

// findAllScansFromDisk performs the actual recursive walk of dataDir
// to discover all scan.json files. This is the slow path.
func (s *Server) findAllScansFromDisk() []scanEntry {
	var results []scanEntry
	filepath.WalkDir(s.dataDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if d.Name() != "scan.json" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		var rec ScanRecord
		if json.Unmarshal(data, &rec) != nil {
			return nil
		}
		results = append(results, scanEntry{dir: filepath.Dir(path), rec: rec})
		return nil
	})
	return results
}

// findAllScansCached returns all scan entries, using the in-memory cache
// when fresh and falling back to a disk walk on cache miss or expiry.
func (s *Server) findAllScansCached() []scanEntry {
	if cached := s.scanCache.get(); cached != nil {
		return cached
	}
	results := s.findAllScansFromDisk()
	s.scanCache.set(results)
	return results
}

// invalidateScanCache marks the scan index cache as stale. Called by
// saveScanRecordTo and any code that creates/deletes/renames scan dirs.
func (s *Server) invalidateScanCache() {
	s.scanCache.invalidate()
}

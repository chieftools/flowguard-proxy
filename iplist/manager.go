package iplist

import (
	"fmt"
	"log"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.chief.tools/flowguard-proxy/cache"
)

// ListConfig represents configuration for a single IP list
type ListConfig struct {
	URL                    string `json:"url,omitempty"`                      // URL to fetch IPs from
	Name                   string `json:"name,omitempty"`                     // Human-readable name for the IP list
	Path                   string `json:"path,omitempty"`                     // Local file path
	Confidence             int    `json:"confidence,omitempty"`               // Minimum confidence level (0-100) for entries in this list
	RefreshIntervalSeconds int    `json:"refresh_interval_seconds,omitempty"` // Refresh interval in seconds
}

// freezeMinPrefixes is the size from which a list answers lookups from a
// frozen copy of its set, which is 20-40% faster at these sizes (see
// BenchmarkSetContains). On the AbuseIPDB list of 173,000 addresses it also
// takes about 35% less memory; on smaller lists it can take up to about 1 MiB
// more, which below this size is not worth the few nanoseconds.
const freezeMinPrefixes = 5000

// IPList represents a single named IP list with its prefix set.
type IPList struct {
	name   string
	config ListConfig
	// lookup is swapped whole on a reload, so lookups read it without a lock.
	lookup  atomic.Pointer[listLookup]
	loaded  bool // tracks if list has been loaded at least once
	entries int
	mu      sync.Mutex
}

// Manager manages multiple named IP lists
type Manager struct {
	// lists is filled by New and not changed after, so it is read without a
	// lock. A configuration change replaces the whole Manager.
	lists    map[string]*IPList
	cache    *cache.Cache
	verbose  bool
	stopChan chan struct{}
	wg       sync.WaitGroup
}

// New creates a new IP list manager
func New(listsConfig map[string]ListConfig, cacheInstance *cache.Cache, verbose bool) (*Manager, error) {
	m := &Manager{
		lists:    make(map[string]*IPList),
		cache:    cacheInstance,
		verbose:  verbose,
		stopChan: make(chan struct{}),
	}

	// Initialize each list
	for name, config := range listsConfig {
		if err := m.addList(name, config); err != nil {
			log.Printf("[ip_list] Failed to initialize list %s: %v", name, err)
			continue
		}
	}

	// Start refresh goroutines for lists with URL sources
	for name, list := range m.lists {
		if list.hasRefreshLoop() {
			m.wg.Add(1)
			go m.refreshLoop(name, list)
		}
	}

	return m, nil
}

// addList creates and loads a new IP list
func (m *Manager) addList(name string, config ListConfig) error {
	list := &IPList{
		name:   name,
		config: config,
	}

	// Load initial data
	if err := list.loadInitial(m.cache, m.verbose); err != nil {
		return fmt.Errorf("failed to load initial data: %w", err)
	}

	m.lists[name] = list

	return nil
}

// load loads IP data into the list's prefix set.
func (l *IPList) load(cacheInstance *cache.Cache, verbose bool) error {
	return l.loadInternal(cacheInstance, verbose, false, true)
}

// loadInitial loads a list without emitting an individual success message.
func (l *IPList) loadInitial(cacheInstance *cache.Cache, verbose bool) error {
	return l.loadInternal(cacheInstance, verbose, false, false)
}

// forceLoad loads IP data into the list's prefix set, bypassing cache TTL but respecting etag.
func (l *IPList) forceLoad(cacheInstance *cache.Cache, verbose bool) error {
	return l.loadInternal(cacheInstance, verbose, true, true)
}

// loadInternal handles the common loading logic for both regular and forced loads
func (l *IPList) loadInternal(cacheInstance *cache.Cache, verbose bool, forceRefresh, logSuccess bool) error {
	var data []byte
	var err error
	var source string
	var wasUpdated bool

	// Fetch data from URL or file
	if l.config.URL != "" {
		source = l.config.URL
		if forceRefresh {
			// Bypass TTL but respect etag
			data, wasUpdated, err = cacheInstance.FetchWithCacheForced(l.config.URL)
		} else {
			cacheTTL := 24 * time.Hour
			if l.config.RefreshIntervalSeconds > 0 {
				cacheTTL = time.Duration(l.config.RefreshIntervalSeconds) * time.Second
			}
			data, wasUpdated, err = cacheInstance.FetchWithCache(l.config.URL, cacheTTL)
		}
		if err != nil {
			// Try local path as fallback
			if l.config.Path != "" {
				log.Printf("[ip_list] Failed to fetch %s from URL, trying local path: %v", l.name, err)
				source = l.config.Path
				data, err = os.ReadFile(l.config.Path)
				wasUpdated = true // File read is always treated as updated
			}
			if err != nil {
				return fmt.Errorf("failed to load from URL or path: %w", err)
			}
		}
	} else if l.config.Path != "" {
		source = l.config.Path
		data, err = os.ReadFile(l.config.Path)
		wasUpdated = true // File read is always treated as updated
		if err != nil {
			return fmt.Errorf("failed to read file: %w", err)
		}
	} else {
		return fmt.Errorf("no URL or path configured")
	}

	// Skip rebuilding if data hasn't changed AND list is already loaded
	l.mu.Lock()
	loaded := l.loaded
	l.mu.Unlock()
	if !wasUpdated && loaded {
		if verbose {
			log.Printf("[ip_list] List '%s' not modified, skipping rebuild", l.name)
		}
		return nil
	}

	newSet, issues, err := ParseSet(data)
	if err != nil {
		return fmt.Errorf("failed to parse IPs: %w", err)
	}
	for _, issue := range issues {
		log.Printf("[ip_list] %v at line %d in %s", issue.Err, issue.Line, source)
	}
	count := newSet.Size()

	l.lookup.Store(newListLookup(newSet))
	l.mu.Lock()
	l.loaded = true
	l.entries = count
	l.mu.Unlock()

	if logSuccess {
		log.Printf("[ip_list] %s", loadedListLogMessage(l.name, source, count, cacheInstance, verbose))
	}
	return nil
}

func loadedListLogMessage(name, source string, count int, cacheInstance *cache.Cache, verbose bool) string {
	if !verbose && cacheInstance.IsAPIURL(source) {
		return fmt.Sprintf("Loaded list '%s': %d entries", name, count)
	}

	return fmt.Sprintf("Loaded list '%s' from %s: %d entries", name, source, count)
}

// Contains checks if an IP address is in the named list
func (m *Manager) Contains(listName string, ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}

	contains, _ := m.ContainsAddr(listName, addr)
	return contains
}

// ContainsAddr reports whether addr is in the named list, and whether the
// list exists. It takes no locks and does not allocate, so rules can call it
// for every request.
func (m *Manager) ContainsAddr(listName string, addr netip.Addr) (contains, exists bool) {
	list, exists := m.lists[listName]
	if !exists {
		return false, false
	}

	return list.lookup.Load().Contains(addr), true
}

// listLookup answers the lookups of a list: from a frozen copy of its set
// when the list is large, from the set otherwise.
type listLookup struct {
	set    *Set
	frozen *FrozenSet
}

func newListLookup(set *Set) *listLookup {
	if set.Size() >= freezeMinPrefixes {
		return &listLookup{frozen: set.Freeze()}
	}

	return &listLookup{set: set}
}

// Contains reports whether addr is in the list.
func (l *listLookup) Contains(addr netip.Addr) bool {
	if l == nil {
		return false
	}
	if l.frozen != nil {
		return l.frozen.Contains(addr)
	}

	return l.set.Contains(addr)
}

// HasList checks if a named list exists
func (m *Manager) HasList(listName string) bool {
	_, exists := m.lists[listName]
	return exists
}

// ReloadListsWithoutRefresh reloads the lists without a refresh loop: lists
// from a local file, which pick up edits to the file, and URL lists without a
// refresh interval, which are fetched again once their cache expires.
func (m *Manager) ReloadListsWithoutRefresh() {
	var lists []*IPList
	for _, list := range m.lists {
		if !list.hasRefreshLoop() {
			lists = append(lists, list)
		}
	}

	for _, list := range lists {
		if err := list.loadInitial(m.cache, m.verbose); err != nil {
			log.Printf("[ip_list] Failed to reload list %s: %v", list.name, err)
		}
	}
}

// hasRefreshLoop reports whether the list refreshes itself from its URL.
func (l *IPList) hasRefreshLoop() bool {
	return l.config.URL != "" && l.config.RefreshIntervalSeconds > 0
}

// refreshLoop periodically refreshes a list from its URL
func (m *Manager) refreshLoop(name string, list *IPList) {
	defer m.wg.Done()

	interval := time.Duration(list.config.RefreshIntervalSeconds) * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if err := list.load(m.cache, m.verbose); err != nil {
				log.Printf("[ip_list] Failed to refresh list %s: %v", name, err)
			}
		case <-m.stopChan:
			return
		}
	}
}

// Stop gracefully shuts down the manager
func (m *Manager) Stop() {
	close(m.stopChan)
	m.wg.Wait()
}

// GetListNames returns the names of all loaded lists
func (m *Manager) GetListNames() []string {
	names := make([]string, 0, len(m.lists))
	for name := range m.lists {
		names = append(names, name)
	}
	return names
}

// Stats returns the number of loaded lists and their combined entry count.
func (m *Manager) Stats() (listCount, entryCount int) {
	for _, list := range m.lists {
		list.mu.Lock()
		entryCount += list.entries
		list.mu.Unlock()
	}

	return len(m.lists), entryCount
}

// RefreshListsByBaseID refreshes all lists that match a base ID
// A base ID matches list names that either equal the base ID exactly
// or have the format "<baseID>@<confidence>"
// This bypasses the normal cache TTL but respects etag for conditional requests
func (m *Manager) RefreshListsByBaseID(baseID string) error {
	var listsToRefresh []*IPList
	for name, list := range m.lists {
		if matchesBaseID(name, baseID) {
			listsToRefresh = append(listsToRefresh, list)
		}
	}

	if len(listsToRefresh) == 0 {
		log.Printf("[ip_list] No lists found matching base ID: %s", baseID)
		return nil
	}

	log.Printf("[ip_list] Refreshing %d list(s) matching base ID: %s", len(listsToRefresh), baseID)

	var lastErr error
	for _, list := range listsToRefresh {
		if err := list.forceLoad(m.cache, m.verbose); err != nil {
			log.Printf("[ip_list] Failed to refresh list %s: %v", list.name, err)
			lastErr = err
		}
	}

	return lastErr
}

// matchesBaseID checks if a list name matches a base ID
// Returns true if name equals baseID or has format "<baseID>@<confidence>"
func matchesBaseID(name, baseID string) bool {
	if name == baseID {
		return true
	}
	// Check if name starts with baseID followed by @
	if strings.HasPrefix(name, baseID+"@") {
		return true
	}
	return false
}

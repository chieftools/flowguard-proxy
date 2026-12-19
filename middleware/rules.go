package middleware

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.chief.tools/flowguard-proxy/config"
	"go.chief.tools/flowguard-proxy/normalization"
)

//go:embed static/blocked.html
var blockedHTML []byte

// ConfigProvider interface for accessing configuration
type ConfigProvider interface {
	GetRules() map[string]*config.Rule
	GetSortedRules() []*config.Rule
	GetActions() map[string]*config.RuleAction
}

// IPListManager interface for IP list lookups
type IPListManager interface {
	// ContainsAddr reports whether addr is in the named list, and whether
	// the list exists.
	ContainsAddr(listName string, addr netip.Addr) (contains, exists bool)
}

// RulesMiddleware implements dynamic rule-based filtering
type RulesMiddleware struct {
	configMgr    ConfigProvider
	challenges   *ChallengeManager
	rateLimiter  *RateLimiter
	keyGenerator *RateLimitKeyGenerator
	// ipListManager is replaced on a configuration reload while requests
	// read it.
	ipListManager atomic.Pointer[IPListManager]
}

// NewRulesMiddleware creates a new rules-based middleware with integrated rate limiting
func NewRulesMiddleware(configMgr ConfigProvider) *RulesMiddleware {
	return &RulesMiddleware{
		configMgr:    configMgr,
		challenges:   NewChallengeManager(configMgr),
		rateLimiter:  NewRateLimiter(time.Minute * 10),
		keyGenerator: NewRateLimitKeyGenerator(),
	}
}

// SetIPListManager sets the IP list manager for iplist rule matching
func (rm *RulesMiddleware) SetIPListManager(manager IPListManager) {
	if manager == nil {
		rm.ipListManager.Store(nil)
		return
	}
	rm.ipListManager.Store(&manager)
}

// Handle evaluates the request against all rules using HTTP middleware pattern
func (rm *RulesMiddleware) Handle(w http.ResponseWriter, r *http.Request, next http.Handler) {
	if strings.HasPrefix(r.URL.Path, FlowGuardCGIPrefix) {
		rm.challenges.HandleInternal(w, r)
		return
	}

	// Get pre-sorted rules for efficient iteration
	rules := rm.configMgr.GetSortedRules()

	// No rules configured, allow by default
	if rules == nil || len(rules) == 0 {
		next.ServeHTTP(w, r)
		return
	}

	facts := newRequestFacts(r)

ruleLoop:
	for _, rule := range rules {
		if rm.matchesRule(facts, rule) {
			actions := rm.configMgr.GetActions()

			action, exists := actions[rule.Action]
			if !exists {
				log.Printf("[middleware:rules] Rule %s references unknown action: %s", rule.ID, rule.Action)
				continue
			}

			switch action.Action {
			case "log":
				// Mark the rule as matched and continue processing
				// This allows subsequent rules to override the log action
				SetRuleMatch(r, rule, action, "log")
				continue

			case "skip_log":
				// Skip the log entry unless a later rule acts on the request
				// or it fails. Evaluation continues, so later rules still
				// apply.
				SetSkipLog(r, rule)
				continue

			case "allow":
				// Mark the rule as matched and allow the request
				SetRuleMatch(r, rule, action, "proxy")
				break ruleLoop

			case "block":
				blockRequest(w, r, action, rule)
				return

			case "rate_limit":
				// We only support one rate limit match per request
				if GetRateLimitApplied(r) {
					continue
				}
				SetRateLimitApplied(r)

				allowed, remaining, resetTime := rm.rateLimiter.IsAllowed(
					rm.keyGenerator.GenerateKeyForAction(rule.ID, rule, action, r),
					action.RequestsPerWindow,
					action.WindowSeconds,
				)

				if !allowed {
					w.Header().Set("X-RateLimit-Limit", fmt.Sprintf("%d", action.RequestsPerWindow))
					w.Header().Set("X-RateLimit-Remaining", fmt.Sprintf("%d", remaining))
					w.Header().Set("X-RateLimit-Reset", fmt.Sprintf("%d", resetTime.Unix()))
					w.Header().Set("X-RateLimit-Policy", fmt.Sprintf("%d;w=%d", action.RequestsPerWindow, action.WindowSeconds))

					blockRequest(w, r, action, rule)
					return
				}

				// We allow the request, but we mark it as matched but without an action taken
				SetRuleMatch(r, rule, nil, "proxy")
				continue

			case "challenge":
				if GetChallengeMatched(r) {
					continue
				}
				SetChallengeMatched(r)

				scope := effectiveClearanceScope(action)
				if valid, reason, clearance := rm.challenges.ClearanceStatus(r, rule, action); valid {
					SetRuleMatch(r, rule, action, "proxy")
					SetChallengeInfo(r, RequestLogEntryChallengeInfo{
						Outcome: "passed",
						Rule:    challengeRuleRefFromPayload(clearance),
						Action:  challengeActionRefFromPayload(clearance),
						Scope:   scope,
					})
					continue
				} else {
					SetChallengeInfo(r, RequestLogEntryChallengeInfo{
						Outcome: challengeIssuedOutcome(r),
						Reason:  reason,
						Rule:    challengeRuleRef(rule),
						Action:  challengeActionRef(action),
						Scope:   scope,
					})
				}

				SetRuleMatch(r, rule, action, "block")
				rm.challenges.ChallengeRequest(w, r, rule, action)
				return

			default:
				log.Printf("[middleware:rules] Unknown action type: %s", action.Action)
				continue
			}
		}
	}

	// No blocking rules matched, allow the request
	next.ServeHTTP(w, r)
}

// matchesRule checks if a request matches a specific rule
func (rm *RulesMiddleware) matchesRule(facts *requestFacts, rule *config.Rule) bool {
	if rule.Conditions == nil {
		return false
	}
	return rm.conditionsMatch(facts, rule.Conditions)
}

// matchesConditions evaluates conditions against r.
func (rm *RulesMiddleware) matchesConditions(r *http.Request, conditions *config.RuleConditions) bool {
	return rm.conditionsMatch(newRequestFacts(r), conditions)
}

// conditionsMatch evaluates conditions recursively
func (rm *RulesMiddleware) conditionsMatch(facts *requestFacts, conditions *config.RuleConditions) bool {
	operator := normalizeConditionOperator(conditions.Operator)

	hasMatches := len(conditions.Matches) > 0
	hasGroups := len(conditions.Groups) > 0
	if !hasMatches && !hasGroups {
		return false
	}

	baseOperator := operator
	if operator == "NAND" {
		baseOperator = "AND"
	} else if operator == "NOR" {
		baseOperator = "OR"
	}

	var result bool
	switch baseOperator {
	case "OR":
		if hasMatches {
			for i := range conditions.Matches {
				if rm.evaluateMatchFor(facts, &conditions.Matches[i]) {
					result = true
					break
				}
			}
		}
		if !result {
			for _, group := range conditions.Groups {
				if rm.conditionsMatch(facts, &group) {
					result = true
					break
				}
			}
		}
	case "AND":
		result = true
		if hasMatches {
			for i := range conditions.Matches {
				if !rm.evaluateMatchFor(facts, &conditions.Matches[i]) {
					result = false
					break
				}
			}
		}
		if result {
			for _, group := range conditions.Groups {
				if !rm.conditionsMatch(facts, &group) {
					result = false
					break
				}
			}
		}
	default:
		return false
	}

	if operator == "NAND" || operator == "NOR" {
		return !result
	}

	return result
}

// evaluateMatches evaluates a list of matches with the specified operator
func (rm *RulesMiddleware) evaluateMatches(r *http.Request, operator string, matches []config.MatchCondition) bool {
	if len(matches) == 0 {
		return false
	}
	facts := newRequestFacts(r)

	switch operator {
	case "OR":
		for _, match := range matches {
			if rm.evaluateMatchFor(facts, &match) {
				return true
			}
		}
		return false
	default:
		// Default to AND
		for _, match := range matches {
			if !rm.evaluateMatchFor(facts, &match) {
				return false
			}
		}
		return true
	}
}

func normalizeConditionOperator(operator string) string {
	operator = strings.TrimSpace(operator)
	if operator == "" {
		return "AND"
	}
	return operator
}

// evaluateMatch evaluates a single match condition against r.
func (rm *RulesMiddleware) evaluateMatch(r *http.Request, match *config.MatchCondition) bool {
	return rm.evaluateMatchFor(newRequestFacts(r), match)
}

// evaluateMatchFor evaluates a single match condition
func (rm *RulesMiddleware) evaluateMatchFor(facts *requestFacts, match *config.MatchCondition) bool {
	r := facts.r
	var value string

	// Extract the value based on type
	switch match.Type {
	case "domain":
		value = facts.host()
	case "registerable-domain":
		value = facts.registerableDomain()
	case "path":
		// Use the path as sent (still percent-encoded, as forwarded upstream)
		// if raw_match is true, otherwise normalize for consistent matching
		if match.RawMatch {
			value = r.URL.EscapedPath()
		} else {
			// Normalize the path for consistent matching (Cloudflare-style normalization)
			value = facts.normalizedPath()
		}
	case "method":
		value = r.Method
	case "header":
		// For header type, the Key field contains the header name
		headerName := match.Key
		if headerName == "" {
			log.Printf("[middleware:rules] Header match missing 'key' field for header name")
			return false
		}
		return rm.matchesHeaderValues(r, headerName, match)
	case "query-param":
		if match.Key == "" {
			log.Printf("[middleware:rules] Query parameter match missing 'key' field")
			return false
		}
		values, present := facts.query()[match.Key]
		return rm.matchesKeyedValues(match, values, present)
	case "cookie":
		if match.Key == "" {
			log.Printf("[middleware:rules] Cookie match missing 'key' field")
			return false
		}
		values := facts.cookieValues(match.Key)
		return rm.matchesKeyedValues(match, values, len(values) > 0)
	case "user-agent":
		return rm.matchesHeaderValues(r, "User-Agent", match)
	case "body":
		value = inspectBody(r).body
		switch match.Match {
		case "exists":
			return value != ""
		case "missing":
			return value == ""
		}
	case "body-truncated":
		value = fmt.Sprintf("%t", inspectBody(r).truncated)
	case "fingerprint-ja4":
		value = GetJA4Fingerprint(r)
		if value == "" {
			return false
		}
	case "behavior":
		metric, exists := BehaviorMetric(r, match.Key)
		threshold, valid := behaviorNumber(match.Value)
		if !exists || !valid {
			return false
		}
		return matchesBehaviorNumber(metric, threshold, match.Match)
	case "ip":
		clientIP := GetClientIP(r)
		host, _, err := net.SplitHostPort(clientIP)
		if err != nil {
			host = clientIP
		}
		value = host
		if isIPTargetMatch(match.Match) {
			return rm.matchesIPValue(value, match)
		}
	case "proxy-ip":
		proxyIP := GetProxyIP(r)
		switch match.Match {
		case "exists":
			return proxyIP != ""
		case "missing":
			return proxyIP == ""
		}
		if proxyIP == "" {
			return false
		}

		host, _, err := net.SplitHostPort(proxyIP)
		if err != nil {
			host = proxyIP
		}
		value = host
		if isIPTargetMatch(match.Match) {
			return rm.matchesIPValue(value, match)
		}
	case "asn":
		clientASNInfo := GetClientASN(r)
		if clientASNInfo == nil {
			return false
		}
		clientASN := clientASNInfo.GetASN()
		if clientASN == 0 {
			return false
		}
		value = fmt.Sprintf("%d", clientASN)
	case "proxy-asn":
		proxyASNInfo := GetProxyASN(r)
		proxyASN := uint(0)
		if proxyASNInfo != nil {
			proxyASN = proxyASNInfo.GetASN()
		}

		switch match.Match {
		case "exists":
			return proxyASN != 0
		case "missing":
			return proxyASN == 0
		}
		if proxyASN == 0 {
			return false
		}

		value = fmt.Sprintf("%d", proxyASN)
	case "as-name":
		clientASNInfo := GetClientASN(r)
		if clientASNInfo == nil {
			return false
		}
		value = clientASNInfo.ASName
	case "as-domain":
		clientASNInfo := GetClientASN(r)
		if clientASNInfo == nil {
			return false
		}
		value = clientASNInfo.ASDomain
	case "country":
		clientASNInfo := GetClientASN(r)
		if clientASNInfo == nil {
			return false
		}
		value = clientASNInfo.CountryCode
	case "continent":
		clientASNInfo := GetClientASN(r)
		if clientASNInfo == nil {
			return false
		}
		value = clientASNInfo.ContinentCode
	case "iplist":
		return rm.matchesIPListValue(GetClientIP(r), match)
	case "proxy-iplist":
		return rm.matchesIPListValue(GetProxyIP(r), match)
	default:
		log.Printf("[middleware:rules] Unknown match type: %s", match.Type)
		return false
	}

	return rm.matchesStringValue(value, match)
}

func matchesBehaviorNumber(metric float64, threshold float64, operator string) bool {
	switch operator {
	case "equals":
		return metric == threshold
	case "not-equals":
		return metric != threshold
	case "greater-than":
		return metric > threshold
	case "greater-than-or-equal":
		return metric >= threshold
	case "less-than":
		return metric < threshold
	case "less-than-or-equal":
		return metric <= threshold
	default:
		return false
	}
}

// requestFacts holds the request values rule conditions match against, each
// derived from the request at most once while its rules are evaluated.
type requestFacts struct {
	r *http.Request

	hostValue               *string
	registerableDomainValue *string
	normalizedPathValue     *string
	queryValues             url.Values
	cookies                 map[string][]string
}

func newRequestFacts(r *http.Request) *requestFacts {
	return &requestFacts{r: r}
}

func (f *requestFacts) host() string {
	if f.hostValue == nil {
		host := normalization.Host(f.r.Host)
		f.hostValue = &host
	}
	return *f.hostValue
}

func (f *requestFacts) registerableDomain() string {
	if f.registerableDomainValue == nil {
		domain := normalization.RegisterableDomain(f.r.Host)
		f.registerableDomainValue = &domain
	}
	return *f.registerableDomainValue
}

func (f *requestFacts) normalizedPath() string {
	if f.normalizedPathValue == nil {
		path := normalization.NormalizePath(f.r.URL.Path)
		f.normalizedPathValue = &path
	}
	return *f.normalizedPathValue
}

func (f *requestFacts) query() url.Values {
	if f.queryValues == nil {
		f.queryValues = normalization.ParseQuery(f.r.URL.RawQuery)
	}
	return f.queryValues
}

func (f *requestFacts) cookieValues(name string) []string {
	if values, ok := f.cookies[name]; ok {
		return values
	}
	values := cookieValues(f.r, name)
	if f.cookies == nil {
		f.cookies = make(map[string][]string)
	}
	f.cookies[name] = values
	return values
}

func cookieValues(r *http.Request, name string) []string {
	return normalization.CookieValues(r.Header.Values("Cookie"), name)
}

func (rm *RulesMiddleware) matchesKeyedValues(match *config.MatchCondition, values []string, present bool) bool {
	switch match.Match {
	case "exists":
		return present
	case "missing":
		return !present
	}

	if !present || len(values) == 0 {
		// A missing key is matched as an empty value, like a missing header,
		// so "token not-equals secret" cannot be evaded by omitting token.
		values = []string{""}
	}

	return rm.matchesStringValues(match, values)
}

// matchesStringValues matches a repeated value. A negated operator means "no
// value matches": a repeated key such as ?q=safe&q=<script> must not satisfy
// not-contains "<" through the safe value alone. Positive operators match when
// any value matches.
func (rm *RulesMiddleware) matchesStringValues(match *config.MatchCondition, values []string) bool {
	if isNegatedOperator(match.Match) {
		for _, value := range values {
			if !rm.matchesStringValue(value, match) {
				return false
			}
		}
		return true
	}

	for _, value := range values {
		if rm.matchesStringValue(value, match) {
			return true
		}
	}
	return false
}

// matchesHeaderValues matches every value of a repeated header, plus the
// comma-joined form that backends such as nginx pass upstream, so a rule
// cannot be evaded by sending a harmless copy of the header first. A missing
// header is matched as an empty value, so negated operators still match it.
func (rm *RulesMiddleware) matchesHeaderValues(r *http.Request, name string, match *config.MatchCondition) bool {
	values := r.Header.Values(name)
	if http.CanonicalHeaderKey(name) == "Host" {
		// net/http moves the Host header out of r.Header into r.Host.
		values = nil
		if r.Host != "" {
			values = []string{r.Host}
		}
	}
	switch match.Match {
	case "exists":
		return hasNonEmptyValue(values)
	case "missing":
		return !hasNonEmptyValue(values)
	}

	switch len(values) {
	case 0:
		values = []string{""}
	case 1:
	default:
		values = append(values[:len(values):len(values)], strings.Join(values, ", "))
	}
	return rm.matchesStringValues(match, values)
}

func hasNonEmptyValue(values []string) bool {
	for _, value := range values {
		if value != "" {
			return true
		}
	}
	return false
}

func isNegatedOperator(operator string) bool {
	switch operator {
	case "not-equals", "not-in", "not-contains", "not-starts-with", "not-ends-with", "not-regex":
		return true
	default:
		return false
	}
}

func isIPTargetMatch(operator string) bool {
	return operator == "equals" || operator == "not-equals" || operator == "in" || operator == "not-in"
}

func (rm *RulesMiddleware) matchesIPValue(value string, match *config.MatchCondition) bool {
	ip, err := netip.ParseAddr(value)
	if err != nil || ip.Zone() != "" {
		return false
	}
	if match.Value == "" && len(match.Values) == 0 {
		return false
	}

	matched := match.IPTargets().Contains(ip)
	if match.Match == "not-equals" || match.Match == "not-in" {
		return !matched
	}
	return matched
}

// matchesStringValue checks if a string value matches the given criteria
func (rm *RulesMiddleware) matchesStringValue(value string, match *config.MatchCondition) bool {
	// Handle regex matching
	if match.Match == "regex" || match.Match == "not-regex" {
		re := match.GetCompiledRegex()
		if re == nil {
			return false
		}
		matched := re.MatchString(value)
		if match.Match == "not-regex" {
			return !matched
		}
		return matched
	}

	// Apply case-insensitive matching if requested
	compareValue := value
	matchValue := match.Value
	if match.CaseInsensitive {
		compareValue = strings.ToLower(value)
		matchValue = strings.ToLower(match.Value)
	}

	// Handle list-based matches
	if len(match.Values) > 0 && (match.Match == "in" || match.Match == "not-in") {
		_, listed := match.ValueSet()[compareValue]
		if match.Match == "not-in" {
			return !listed
		}
		return listed
	}

	// Handle string matches
	switch match.Match {
	case "equals":
		return compareValue == matchValue
	case "not-equals":
		return compareValue != matchValue
	case "contains":
		return strings.Contains(compareValue, matchValue)
	case "not-contains":
		return !strings.Contains(compareValue, matchValue)
	case "starts-with":
		return strings.HasPrefix(compareValue, matchValue)
	case "not-starts-with":
		return !strings.HasPrefix(compareValue, matchValue)
	case "ends-with":
		return strings.HasSuffix(compareValue, matchValue)
	case "not-ends-with":
		return !strings.HasSuffix(compareValue, matchValue)
	default:
		log.Printf("[middleware:rules] Unknown match type: %s", match.Match)
		return false
	}
}

// matchesIPListValue checks if an IP is in the specified in-memory IP list.
func (rm *RulesMiddleware) matchesIPListValue(ipValue string, match *config.MatchCondition) bool {
	// Check if IP list manager is available
	managerRef := rm.ipListManager.Load()
	if managerRef == nil {
		log.Printf("[middleware:rules] IPList manager not initialized, cannot check list %s", match.Value)
		return false
	}
	manager := *managerRef

	addr, ok := parseRequestAddr(ipValue)
	if !ok {
		return false
	}

	// With a confidence, the "<value>@<confidence>" list is checked when it
	// exists and "<value>" otherwise.
	var contains, exists bool
	if listName := match.ConfidenceListName(); listName != "" {
		contains, exists = manager.ContainsAddr(listName, addr)
	}
	if !exists {
		contains, _ = manager.ContainsAddr(match.Value, addr)
	}

	// Handle "in" vs "not-in"
	if match.Match == "not-in" {
		return !contains // IP is NOT in the list
	}
	return contains // IP IS in the list
}

// parseRequestAddr parses a request IP with or without a port. Like
// net.ParseIP it rejects an address with a zone.
func parseRequestAddr(value string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(value)
	if err != nil {
		addrPort, portErr := netip.ParseAddrPort(value)
		if portErr != nil {
			return netip.Addr{}, false
		}
		addr = addrPort.Addr()
	}

	return addr, addr.Zone() == ""
}

// Stop stops the rate limiter cleanup process
func (rm *RulesMiddleware) Stop() {
	if rm.rateLimiter != nil {
		rm.rateLimiter.Stop()
	}
	if rm.challenges != nil {
		rm.challenges.Stop()
	}
}

// acceptsHTML checks if the request accepts HTML responses
func acceptsHTML(r *http.Request) bool {
	accept := r.Header.Get("Accept")
	if accept == "" {
		return false
	}
	// Check if Accept header contains text/html
	return strings.Contains(accept, "text/html") || strings.Contains(accept, "*/*")
}

// blockRequest sends a block response based on the action configuration
func blockRequest(w http.ResponseWriter, r *http.Request, action *config.RuleAction, rule *config.Rule) {
	// Set rule match information in context for logging
	SetRuleMatch(r, rule, action, action.Action)

	// Use configured status and message, or defaults
	message := action.Message
	if message == "" {
		switch action.Action {
		case "rate_limit":
			message = "Rate limit exceeded"
		default:
			message = "Forbidden"
		}
	}

	status := action.Status
	if status == 0 {
		switch action.Action {
		case "rate_limit":
			status = http.StatusTooManyRequests
		default:
			status = http.StatusForbidden
		}
	}

	writeBlockedResponse(w, r, status, message)
}

// writeBlockedResponse renders the standard FlowGuard block response without
// attaching rule metadata. Callers are responsible for setting their own log
// context before invoking it.
func writeBlockedResponse(w http.ResponseWriter, r *http.Request, status int, message string) {
	streamID := GetStreamID(r)

	// Add Via header to blocked responses to match proxied responses and our stream ID
	w.Header().Add("Via", fmt.Sprintf("%d.%d flowguard", r.ProtoMajor, r.ProtoMinor))
	AddStreamIDHeader(w.Header(), r)

	if acceptsHTML(r) {
		// Replace placeholders in the HTML template
		html := bytes.ReplaceAll(blockedHTML, []byte("%%STREAM_ID%%"), []byte(streamID))
		html = bytes.ReplaceAll(html, []byte("%%MESSAGE%%"), []byte(message))

		h := w.Header()

		// Delete the Content-Length header, which might be for some other content.
		// Assuming the error string fits in the writer's buffer, we'll figure
		// out the correct Content-Length for it later.
		//
		// We don't delete Content-Encoding, because some middleware sets
		// Content-Encoding: gzip and wraps the ResponseWriter to compress on-the-fly.
		// See https://go.dev/issue/66343.
		h.Del("Content-Length")

		// There might be content type already set, but we reset it to text/html for the error page.
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("X-Content-Type-Options", "nosniff")

		w.WriteHeader(status)
		w.Write(html)

		return
	}

	// Fall back to plain text response
	http.Error(w, message, status)
}

// RateLimiter manages rate limiting counters using sliding window algorithm
type RateLimiter struct {
	entries       map[string]*RateLimitEntry
	mutex         sync.Mutex
	cleanupTicker *time.Ticker
	stopCleanup   chan struct{}
	maxEntries    int

	capacityRejections  uint64
	lastCapacityCleanup time.Time
}

// RateLimitEntry represents a sliding window counter for rate limiting
type RateLimitEntry struct {
	timestamps timestampQueue
	expiresAt  time.Time
}

type timestampQueue struct {
	values []int64
	head   int
	size   int
}

const (
	defaultMaxRateLimitEntries       = 100_000
	rateLimitCapacityCleanupInterval = time.Second
)

// NewRateLimiter creates a new rate limiter with automatic cleanup
func NewRateLimiter(cleanupInterval time.Duration) *RateLimiter {
	return newRateLimiter(cleanupInterval, defaultMaxRateLimitEntries)
}

func newRateLimiter(cleanupInterval time.Duration, maxEntries int) *RateLimiter {
	rl := &RateLimiter{
		entries:     make(map[string]*RateLimitEntry),
		stopCleanup: make(chan struct{}),
		maxEntries:  maxEntries,
	}

	// Start cleanup goroutine
	rl.cleanupTicker = time.NewTicker(cleanupInterval)
	go rl.cleanupLoop()

	return rl
}

// IsAllowed checks if a request should be allowed based on rate limiting
// Returns (allowed, remainingRequests, resetTime)
func (rl *RateLimiter) IsAllowed(key string, maxRequests int, windowSeconds int) (bool, int, time.Time) {
	now := time.Now()
	windowDuration := time.Duration(windowSeconds) * time.Second
	windowStart := now.Add(-windowDuration).UnixNano()

	rl.mutex.Lock()
	defer rl.mutex.Unlock()

	entry, exists := rl.entries[key]
	if !exists {
		if len(rl.entries) >= rl.maxEntries && now.Sub(rl.lastCapacityCleanup) >= rateLimitCapacityCleanupInterval {
			rl.removeExpiredEntries(now)
			rl.lastCapacityCleanup = now
		}
		if len(rl.entries) >= rl.maxEntries {
			rl.capacityRejections++
			return false, 0, now.Add(windowDuration)
		}

		entry = &RateLimitEntry{}
		rl.entries[key] = entry
	}

	entry.timestamps.RemoveThrough(windowStart)
	currentCount := entry.timestamps.Len()

	if currentCount >= maxRequests {
		if currentCount > 0 {
			return false, 0, time.Unix(0, entry.timestamps.Oldest()).Add(windowDuration)
		}

		entry.expiresAt = now.Add(windowDuration)
		return false, 0, entry.expiresAt
	}

	entry.timestamps.Add(now.UnixNano(), maxRequests)
	entry.expiresAt = now.Add(windowDuration)
	remaining := maxRequests - (currentCount + 1)

	return true, remaining, entry.expiresAt
}

func (q *timestampQueue) Add(timestamp int64, maxSize int) {
	if q.size == len(q.values) {
		capacity := max(1, len(q.values)*2)
		if maxSize > 0 {
			capacity = min(capacity, maxSize)
		}

		values := make([]int64, capacity)
		for index := range q.size {
			values[index] = q.values[(q.head+index)%len(q.values)]
		}
		q.values = values
		q.head = 0
	}

	index := (q.head + q.size) % len(q.values)
	q.values[index] = timestamp
	q.size++
}

func (q *timestampQueue) RemoveThrough(timestamp int64) {
	for q.size > 0 && q.Oldest() <= timestamp {
		q.values[q.head] = 0
		q.head = (q.head + 1) % len(q.values)
		q.size--
	}

	if q.size == 0 {
		q.values = nil
		q.head = 0
	}
}

func (q *timestampQueue) Len() int {
	return q.size
}

func (q *timestampQueue) Oldest() int64 {
	if q.size == 0 {
		return 0
	}
	return q.values[q.head]
}

func (q *timestampQueue) Newest() int64 {
	if q.size == 0 {
		return 0
	}
	return q.values[(q.head+q.size-1)%len(q.values)]
}

// cleanupLoop periodically removes expired entries to prevent memory leaks
func (rl *RateLimiter) cleanupLoop() {
	for {
		select {
		case <-rl.cleanupTicker.C:
			rl.cleanup()
		case <-rl.stopCleanup:
			rl.cleanupTicker.Stop()
			return
		}
	}
}

// cleanup removes entries that haven't been accessed recently
func (rl *RateLimiter) cleanup() {
	now := time.Now()

	rl.mutex.Lock()
	defer rl.mutex.Unlock()
	rl.removeExpiredEntries(now)
}

func (rl *RateLimiter) removeExpiredEntries(now time.Time) {
	for key, entry := range rl.entries {
		if entry.expiresAt.IsZero() || !entry.expiresAt.After(now) {
			delete(rl.entries, key)
		}
	}
}

// Stop stops the cleanup goroutine
func (rl *RateLimiter) Stop() {
	close(rl.stopCleanup)
}

// GetStats returns current rate limiter statistics
func (rl *RateLimiter) GetStats() map[string]interface{} {
	rl.mutex.Lock()
	defer rl.mutex.Unlock()

	stats := make(map[string]interface{})
	stats["total_keys"] = len(rl.entries)

	activeKeys := 0
	now := time.Now()
	recentThreshold := now.Add(-time.Minute * 5) // Consider active if accessed in last 5 minutes

	for _, entry := range rl.entries {
		if entry.timestamps.Len() > 0 && time.Unix(0, entry.timestamps.Newest()).After(recentThreshold) {
			activeKeys++
		}
	}

	stats["active_keys"] = activeKeys
	stats["capacity_rejections"] = rl.capacityRejections
	return stats
}

// RateLimitKeyGenerator generates unique keys for rate limiting based on rule conditions
type RateLimitKeyGenerator struct{}

// NewRateLimitKeyGenerator creates a new key generator
func NewRateLimitKeyGenerator() *RateLimitKeyGenerator {
	return &RateLimitKeyGenerator{}
}

// defaultRateLimitPartitions applies when an action has no partition_by, so
// every client gets its own bucket.
var defaultRateLimitPartitions = []string{"client.ip"}

// GenerateKeyForAction creates the rate limit bucket key for a request from the
// action's partition_by dimensions, or per client when none are configured.
func (kg *RateLimitKeyGenerator) GenerateKeyForAction(ruleID string, rule *config.Rule, action *config.RuleAction, r *http.Request) string {
	partitions := defaultRateLimitPartitions
	if action != nil && action.PartitionBy != nil {
		partitions = *action.PartitionBy
	}

	keyParts := []string{"rule:" + ruleID}
	for _, dimension := range partitions {
		value := ""
		switch dimension {
		case "client.ip":
			value = clientBucketKey(GetClientIP(r))
		case "connection.id":
			value = GetConnectionID(r)
		case "request.fingerprint.ja4":
			value = GetJA4Fingerprint(r)
		case "request.url.domain":
			value = normalization.Host(r.Host)
		case "request.url.path":
			value = normalization.NormalizePath(r.URL.Path)
		default:
			continue
		}
		if value == "" {
			value = "<missing>"
		}
		keyParts = append(keyParts, dimension+":"+value)
	}

	return hashRateLimitKeyParts(keyParts)
}

// clientBucketKey groups IPv6 clients by /64, the allocation a single
// subscriber or server usually controls, so rotating addresses within it
// does not create fresh rate limit buckets, attempt limits or behavior
// counters. IPv4 addresses are used as is.
func clientBucketKey(clientIP string) string {
	addr, err := netip.ParseAddr(clientIP)
	if err != nil {
		return clientIP
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}

func hashRateLimitKeyParts(keyParts []string) string {
	sort.Strings(keyParts)

	h := sha256.New()
	for _, part := range keyParts {
		h.Write([]byte(part))
		h.Write([]byte("|"))
	}

	return fmt.Sprintf("rl_%x", h.Sum(nil)[:16])
}

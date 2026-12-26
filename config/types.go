package config

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"go.chief.tools/flowguard-proxy/iplist"
	"go.chief.tools/flowguard-proxy/pusher"
)

// Config represents the complete application configuration
type Config struct {
	ID             string                 `json:"id,omitempty"`
	Host           *HostConfig            `json:"host,omitempty"`
	Rules          map[string]*Rule       `json:"rules"`
	Server         *ServerConfig          `json:"server,omitempty"`
	Actions        map[string]*RuleAction `json:"actions"`
	Logging        *LoggingConfig         `json:"logging,omitempty"`
	IPLists        *IPListsConfig         `json:"ip_lists,omitempty"`
	Updates        *UpdatesConfig         `json:"updates,omitempty"`
	Firewall       *FirewallConfig        `json:"firewall,omitempty"`
	Fail2Ban       *Fail2BanConfig        `json:"fail2ban,omitempty"`
	Realtime       *pusher.Config         `json:"realtime,omitempty"`
	Heartbeat      *HeartbeatConfig       `json:"heartbeat,omitempty"`
	Challenges     *ChallengesConfig      `json:"challenges,omitempty"`
	IPDatabase     *IPDatabaseConfig      `json:"ip_database,omitempty"`
	TrustedProxies *TrustedProxiesConfig  `json:"trusted_proxies,omitempty"`
}

type HostConfig struct {
	ID              string `json:"id,omitempty"`
	Key             string `json:"key,omitempty"`
	Name            string `json:"name,omitempty"`
	Team            string `json:"team,omitempty"`
	CacheDir        string `json:"cache_dir,omitempty"`
	CertPath        string `json:"cert_path,omitempty"`
	ACMEPath        string `json:"acme_path,omitempty"`
	NginxConfigPath string `json:"nginx_config_path,omitempty"`
	DefaultHostname string `json:"default_hostname,omitempty"`
}

type ServerConfig struct {
	BindAddresses  []string         `json:"bind_addresses,omitempty"`
	Protocols      *ProtocolsConfig `json:"protocols,omitempty"`
	AdvertiseHTTP3 *bool            `json:"advertise_http3,omitempty"`
	Upstream       *UpstreamConfig  `json:"upstream,omitempty"`
}

type ProtocolsConfig struct {
	HTTP1 *bool `json:"http1,omitempty"`
	HTTP2 *bool `json:"http2,omitempty"`
	HTTP3 *bool `json:"http3,omitempty"`
}

type UpstreamConfig struct {
	ClientIPMode string `json:"client_ip_mode,omitempty"`
	// MaxIdleConnsPerHost is how many idle connections to each site the pool
	// that all clients share in headers mode keeps open to the web server.
	MaxIdleConnsPerHost int                        `json:"max_idle_conns_per_host,omitempty"`
	Headers             *UpstreamHeadersConfig     `json:"headers,omitempty"`
	Transparent         *TransparentUpstreamConfig `json:"transparent,omitempty"`
}

type UpstreamHeadersConfig struct {
	StreamID  *bool `json:"stream_id,omitempty"`
	IPCountry *bool `json:"ip_country,omitempty"`
}

type TransparentUpstreamConfig struct {
	FWMark          uint32 `json:"fwmark,omitempty"`
	RouteTable      uint32 `json:"route_table,omitempty"`
	RulePriority    uint32 `json:"rule_priority,omitempty"`
	MaxClientPools  int    `json:"max_client_pools,omitempty"`
	PoolIdleSeconds int    `json:"pool_idle_seconds,omitempty"`
	// MaxIdleConnsPerClient is how many idle connections to each site a
	// client's pool keeps open to the web server.
	MaxIdleConnsPerClient int           `json:"max_idle_conns_per_client,omitempty"`
	AddressPairs          []AddressPair `json:"address_pairs,omitempty"`
}

// AddressPair maps an IPv4 bind address to the IPv6 bind address that reaches
// the same backend. An empty IPv6 marks the IPv4 address as IPv4-only.
type AddressPair struct {
	IPv4 string `json:"ipv4"`
	IPv6 string `json:"ipv6,omitempty"`
}

type ProtocolSettings struct {
	HTTP1 bool
	HTTP2 bool
	HTTP3 bool
}

type LoggingConfig struct {
	Sinks           map[string]map[string]interface{} `json:"sinks,omitempty"`
	HeaderWhitelist []string                          `json:"header_whitelist,omitempty"`
}

type UpdatesConfig struct {
	AllowUnattended bool `json:"allow_unattended"`
}

type FirewallConfig struct {
	MonitorEnabled       *bool `json:"monitor_enabled,omitempty"`
	AutoRepair           *bool `json:"auto_repair,omitempty"`
	CheckIntervalSeconds int   `json:"check_interval_seconds,omitempty"`
}

type Fail2BanConfig struct {
	Enabled bool `json:"enabled"`
}

type HeartbeatConfig struct {
	Enabled         *bool `json:"enabled,omitempty"`
	JitterSeconds   int   `json:"jitter_seconds,omitempty"`
	IntervalSeconds int   `json:"interval_seconds,omitempty"`
}

type ChallengesConfig struct {
	CookieName           string `json:"cookie_name,omitempty"`
	DefaultTTLSeconds    *int   `json:"default_ttl_seconds,omitempty"`
	MinPageTimeMs        *int   `json:"min_page_time_ms,omitempty"`
	BindIP               *bool  `json:"bind_ip,omitempty"`
	BindUserAgent        *bool  `json:"bind_user_agent,omitempty"`
	NonHTMLStatus        int    `json:"non_html_status,omitempty"`
	MaxAttemptsPerWindow *int   `json:"max_attempts_per_window,omitempty"`
	AttemptWindowSeconds *int   `json:"attempt_window_seconds,omitempty"`
	Secret               string `json:"secret,omitempty"`

	PoW *PoWChallengeConfig `json:"pow,omitempty"`
}

type PoWChallengeConfig struct {
	ChallengeTTLSeconds *int   `json:"challenge_ttl_seconds,omitempty"`
	DifficultyBits      int    `json:"difficulty_bits,omitempty"`
	Algorithm           string `json:"algorithm,omitempty"`
	PBKDF2Iterations    int    `json:"pbkdf2_iterations,omitempty"`
	EffortMode          string `json:"effort_mode,omitempty"`
	WorkUnits           int    `json:"work_units,omitempty"`
}

type IPDatabaseConfig struct {
	URL                    string `json:"url"`
	RefreshIntervalSeconds int    `json:"refresh_interval_seconds"`
}

type TrustedProxiesConfig struct {
	IPNets                 []string                      `json:"ipnets,omitempty"`
	HeaderAuth             *TrustedProxyHeaderAuthConfig `json:"header_auth,omitempty"`
	ProxyProtocol          *ProxyProtocolConfig          `json:"proxy_protocol,omitempty"`
	RefreshIntervalSeconds int                           `json:"refresh_interval_seconds"`
}

// ProxyProtocolConfig lists the layer 4 load balancers that may set the client
// address with a PROXY protocol header.
type ProxyProtocolConfig struct {
	IPNets []string `json:"ipnets"`
}

type TrustedProxyHeaderAuthConfig struct {
	Header *string  `json:"header,omitempty"`
	Values []string `json:"values"`
}

type IPListsConfig map[string]*IPListConfig

type IPListConfig struct {
	URL                    string `json:"url,omitempty"`
	Name                   string `json:"name,omitempty"`
	Path                   string `json:"path,omitempty"`
	Confidence             int    `json:"confidence,omitempty"`
	RefreshIntervalSeconds int    `json:"refresh_interval_seconds,omitempty"`
}

type Rule struct {
	ID         string          // Rule ID from the map key
	Name       string          `json:"name"`
	Action     string          `json:"action"`
	SortOrder  *int            `json:"sort_order,omitempty"` // Optional: explicit ordering (lower = processed first)
	Conditions *RuleConditions `json:"conditions"`
}

type RuleAction struct {
	ID                string                     // Action ID from the map key
	Name              string                     `json:"name"`
	Action            string                     `json:"action"`                        // "log", "skip_log", "allow", "block", "rate_limit", or "challenge"
	Status            int                        `json:"status,omitempty"`              // HTTP status code (for block actions)
	Message           string                     `json:"message,omitempty"`             // Response message (for block actions)
	WindowSeconds     int                        `json:"window_seconds,omitempty"`      // Time window in seconds (for rate_limit actions)
	RequestsPerWindow int                        `json:"requests_per_window,omitempty"` // Max requests in time window (for rate_limit actions)
	PartitionBy       *[]string                  `json:"partition_by,omitempty"`        // Bucket dimensions; nil partitions by client.ip, empty is one bucket per rule
	Challenge         *RuleActionChallengeConfig `json:"challenge,omitempty"`
}

type RuleConditions struct {
	Operator string           `json:"operator,omitempty"` // AND, OR, NAND, NOR
	Groups   []RuleConditions `json:"groups,omitempty"`
	Matches  []MatchCondition `json:"matches,omitempty"`
	Comment  string           `json:"comment,omitempty"`
}

type MatchCondition struct {
	Type            string   `json:"type"`          // path, method, domain, ip, proxy-ip, agent, header, query-param, cookie, body, body-truncated, asn, proxy-asn, iplist, proxy-iplist, fingerprint-ja4, behavior
	Match           string   `json:"match"`         // equals, contains, regex, in, not-in, etc.
	Key             string   `json:"key,omitempty"` // For keyed matches: header name, query parameter, or cookie name
	Value           string   `json:"value,omitempty"`
	Values          []string `json:"values,omitempty"`
	CaseInsensitive bool     `json:"case_insensitive,omitempty"`
	Confidence      int      `json:"confidence,omitempty"` // Minimum confidence level (0-100) for IP list matches
	RawMatch        bool     `json:"raw_match,omitempty"`  // Skip normalization for path matching
	compiledRegex   *regexp.Regexp
	ipTargets       *iplist.Set
	valueSet        map[string]struct{}
	confidenceList  string
}

type RuleActionChallengeConfig struct {
	Type             string `json:"type,omitempty"`
	TTLSeconds       *int   `json:"ttl_seconds,omitempty"`
	MinPageTimeMs    *int   `json:"min_page_time_ms,omitempty"`
	DifficultyBits   int    `json:"difficulty_bits,omitempty"`
	Algorithm        string `json:"algorithm,omitempty"`
	PBKDF2Iterations int    `json:"pbkdf2_iterations,omitempty"`
	EffortMode       string `json:"effort_mode,omitempty"`
	WorkUnits        int    `json:"work_units,omitempty"`
	ClearanceScope   string `json:"clearance_scope,omitempty"`
}

// GetCompiledRegex returns the compiled regex for a MatchCondition
func (m *MatchCondition) GetCompiledRegex() *regexp.Regexp {
	return m.compiledRegex
}

// IPTargets returns the IP addresses and CIDRs in Value and Values as a set.
// Conditions loaded from the configuration file have it built once at load;
// others build it on each call.
func (m *MatchCondition) IPTargets() *iplist.Set {
	if m.ipTargets != nil {
		return m.ipTargets
	}

	return buildIPTargets(m)
}

func buildIPTargets(m *MatchCondition) *iplist.Set {
	prefixes := make([]netip.Prefix, 0, len(m.Values)+1)
	for _, target := range append([]string{m.Value}, m.Values...) {
		if prefix, err := iplist.ParsePrefix(target); err == nil {
			prefixes = append(prefixes, prefix)
		}
	}

	return iplist.NewSet(prefixes)
}

// ConfidenceListName returns the "<value>@<confidence>" IP list an iplist or
// proxy-iplist match checks before Value, or "" when it sets no confidence.
// Conditions loaded from the configuration file have it built once at load;
// others build it on each call.
func (m *MatchCondition) ConfidenceListName() string {
	if m.Confidence <= 0 {
		return ""
	}
	if m.confidenceList != "" {
		return m.confidenceList
	}

	return buildConfidenceListName(m)
}

func buildConfidenceListName(m *MatchCondition) string {
	return m.Value + "@" + strconv.Itoa(m.Confidence)
}

// ValueSet returns Values as a set, lowercased for case-insensitive matches.
// Conditions loaded from the configuration file have it built once at load;
// others build it on each call.
func (m *MatchCondition) ValueSet() map[string]struct{} {
	if m.valueSet != nil {
		return m.valueSet
	}

	return buildValueSet(m)
}

func buildValueSet(m *MatchCondition) map[string]struct{} {
	set := make(map[string]struct{}, len(m.Values))
	for _, value := range m.Values {
		if m.CaseInsensitive {
			value = strings.ToLower(value)
		}
		set[value] = struct{}{}
	}

	return set
}

// SetCompiledRegexInternal sets the compiled regex (for testing)
func (m *MatchCondition) SetCompiledRegexInternal(re *regexp.Regexp) {
	m.compiledRegex = re
}

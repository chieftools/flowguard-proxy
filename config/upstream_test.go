package config

import (
	"strings"
	"testing"
)

func TestTransparentUpstreamSettingsDefaults(t *testing.T) {
	cfg := &Config{}

	if got := cfg.UpstreamClientIPMode(); got != UpstreamClientIPModeHeaders {
		t.Fatalf("expected default mode %q, got %q", UpstreamClientIPModeHeaders, got)
	}
	settings := cfg.TransparentUpstreamSettings()
	if settings.FWMark != DefaultTransparentFWMark ||
		settings.RouteTable != DefaultTransparentRouteTable ||
		settings.RulePriority != DefaultTransparentRulePriority ||
		settings.MaxClientPools != DefaultTransparentMaxClientPools ||
		settings.PoolIdleSeconds != DefaultTransparentPoolIdleSeconds ||
		settings.MaxIdleConnsPerClient != DefaultTransparentMaxIdleConnsPerClient {
		t.Fatalf("unexpected transparent defaults: %#v", settings)
	}
}

func TestTransparentUpstreamSettingsOverrides(t *testing.T) {
	cfg := &Config{Server: &ServerConfig{Upstream: &UpstreamConfig{
		ClientIPMode: UpstreamClientIPModeTransparent,
		Transparent: &TransparentUpstreamConfig{
			FWMark:                100,
			RouteTable:            101,
			RulePriority:          102,
			MaxClientPools:        103,
			PoolIdleSeconds:       104,
			MaxIdleConnsPerClient: 105,
			AddressPairs: []AddressPair{{
				IPv4: "192.0.2.10",
				IPv6: "2001:db8::10",
			}},
		},
	}}}

	if got := cfg.UpstreamClientIPMode(); got != UpstreamClientIPModeTransparent {
		t.Fatalf("expected transparent mode, got %q", got)
	}
	settings := cfg.TransparentUpstreamSettings()
	if settings.FWMark != 100 || settings.RouteTable != 101 ||
		settings.RulePriority != 102 || settings.MaxClientPools != 103 ||
		settings.PoolIdleSeconds != 104 || settings.MaxIdleConnsPerClient != 105 || len(settings.AddressPairs) != 1 {
		t.Fatalf("unexpected settings: %#v", settings)
	}
}

func TestUpstreamMaxIdleConnsPerHost(t *testing.T) {
	if got := (&Config{}).UpstreamMaxIdleConnsPerHost(); got != DefaultUpstreamMaxIdleConnsPerHost {
		t.Fatalf("default = %d, want %d", got, DefaultUpstreamMaxIdleConnsPerHost)
	}

	cfg := &Config{Server: &ServerConfig{Upstream: &UpstreamConfig{MaxIdleConnsPerHost: 512}}}
	if got := cfg.UpstreamMaxIdleConnsPerHost(); got != 512 {
		t.Fatalf("configured = %d, want 512", got)
	}
}

func TestValidateUpstreamConfig(t *testing.T) {
	tests := []struct {
		name     string
		upstream *UpstreamConfig
		wantErr  string
	}{
		{
			name: "valid explicit pair",
			upstream: &UpstreamConfig{
				ClientIPMode: UpstreamClientIPModeTransparent,
				Transparent: &TransparentUpstreamConfig{
					AddressPairs: []AddressPair{{IPv4: "192.0.2.10", IPv6: "2001:db8::10"}},
				},
			},
		},
		{
			name: "valid IPv4-only entry",
			upstream: &UpstreamConfig{
				ClientIPMode: UpstreamClientIPModeTransparent,
				Transparent: &TransparentUpstreamConfig{
					AddressPairs: []AddressPair{
						{IPv4: "192.0.2.10", IPv6: "2001:db8::10"},
						{IPv4: "192.0.2.20"},
					},
				},
			},
		},
		{
			name:     "unknown mode",
			upstream: &UpstreamConfig{ClientIPMode: "automatic"},
			wantErr:  "client_ip_mode",
		},
		{
			name:     "negative idle connections per host",
			upstream: &UpstreamConfig{MaxIdleConnsPerHost: -1},
			wantErr:  "max_idle_conns_per_host",
		},
		{
			name: "negative idle connections per client",
			upstream: &UpstreamConfig{Transparent: &TransparentUpstreamConfig{
				MaxIdleConnsPerClient: -1,
			}},
			wantErr: "max_idle_conns_per_client",
		},
		{
			name: "reserved route table",
			upstream: &UpstreamConfig{Transparent: &TransparentUpstreamConfig{
				RouteTable: 254,
			}},
			wantErr: "reserved routing table",
		},
		{
			name: "wrong address family",
			upstream: &UpstreamConfig{Transparent: &TransparentUpstreamConfig{
				AddressPairs: []AddressPair{{IPv4: "2001:db8::1", IPv6: "2001:db8::2"}},
			}},
			wantErr: "valid IPv4",
		},
		{
			name: "duplicate address",
			upstream: &UpstreamConfig{Transparent: &TransparentUpstreamConfig{
				AddressPairs: []AddressPair{
					{IPv4: "192.0.2.1", IPv6: "2001:db8::1"},
					{IPv4: "192.0.2.1", IPv6: "2001:db8::2"},
				},
			}},
			wantErr: "duplicate IPv4",
		},
		{
			name: "IPv4-only entry for a paired address",
			upstream: &UpstreamConfig{Transparent: &TransparentUpstreamConfig{
				AddressPairs: []AddressPair{
					{IPv4: "192.0.2.1", IPv6: "2001:db8::1"},
					{IPv4: "192.0.2.1"},
				},
			}},
			wantErr: "duplicate IPv4",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateUpstreamConfig(&Config{Server: &ServerConfig{Upstream: tt.upstream}})
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("validateUpstreamConfig: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestUpstreamHeaderSettingsDefaultsToAllEnabled(t *testing.T) {
	settings := (*Config)(nil).UpstreamHeaderSettings()

	if !settings.StreamID || !settings.IPCountry {
		t.Fatalf("expected all upstream headers enabled by default, got %+v", settings)
	}
}

func TestUpstreamHeaderSettingsAppliesOverrides(t *testing.T) {
	cfg := &Config{
		Server: &ServerConfig{
			Upstream: &UpstreamConfig{
				Headers: &UpstreamHeadersConfig{
					IPCountry: boolPtr(false),
				},
			},
		},
	}

	settings := cfg.UpstreamHeaderSettings()

	if !settings.StreamID {
		t.Fatal("expected stream ID header to keep its default enabled state")
	}
	if settings.IPCountry {
		t.Fatal("expected IP country header to be disabled")
	}
}

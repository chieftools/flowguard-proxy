package proxy

import (
	"testing"

	"go.chief.tools/flowguard-proxy/config"
	"go.chief.tools/flowguard-proxy/middleware"
	"go.chief.tools/flowguard-proxy/standalone/certmanager"
)

func TestOrdinaryTransportIdleConnectionLimits(t *testing.T) {
	tests := []struct {
		name        string
		configured  int
		wantPerHost int
		wantTotal   int
	}{
		{name: "default", configured: 0, wantPerHost: 32, wantTotal: 200},
		{name: "low limit keeps the minimum for all sites", configured: 4, wantPerHost: 4, wantTotal: 200},
		{name: "high limit raises the total", configured: 512, wantPerHost: 512, wantTotal: 1024},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := NewServer(&ServerConfig{scheme: "http", bindAddr: "127.0.0.1", maxIdleConnsPerHost: tt.configured})
			transport := server.newOrdinaryUpstreamTransport(false)
			if transport.MaxIdleConnsPerHost != tt.wantPerHost || transport.MaxIdleConns != tt.wantTotal {
				t.Fatalf("idle connections = %d per host, %d in total; want %d and %d",
					transport.MaxIdleConnsPerHost, transport.MaxIdleConns, tt.wantPerHost, tt.wantTotal)
			}
		})
	}
}

func TestManagerPassesTheIdleConnectionLimitToItsServers(t *testing.T) {
	manager := &Manager{
		config: &Config{
			BindAddrs:  []string{"127.0.0.1"},
			HTTPPort:   "0",
			HTTPSPort:  "0",
			NoRedirect: true,
		},
		configManager:       &config.Manager{},
		certManager:         certmanager.New(certmanager.Config{}),
		middlewareChain:     middleware.NewChain(),
		maxIdleConnsPerHost: 512,
		serveErrChan:        make(chan error, 4),
	}
	t.Cleanup(manager.certManager.Stop)
	t.Cleanup(manager.middlewareChain.Stop)

	servers, err := manager.startServers(config.ProtocolSettings{HTTP1: true, HTTP2: true}, false)
	t.Cleanup(func() { manager.stopServers(servers) })
	if err != nil {
		t.Fatalf("start servers: %v", err)
	}
	if len(servers) != 2 {
		t.Fatalf("expected an HTTP and an HTTPS server, got %d", len(servers))
	}
	for _, server := range servers {
		if got := server.config.maxIdleConnsPerHost; got != 512 {
			t.Errorf("%s server keeps %d idle connections per host, want 512", server.config.scheme, got)
		}
	}
}

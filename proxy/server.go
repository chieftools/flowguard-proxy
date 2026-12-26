package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.chief.tools/flowguard-proxy/config"
	"go.chief.tools/flowguard-proxy/fingerprint"
	"go.chief.tools/flowguard-proxy/middleware"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	statusClientClosedRequest   = 499
	statusRequestClosedByPolicy = 444

	// activeRequestCloseTimeout bounds how long Shutdown waits for handlers to
	// return after their connections were closed.
	activeRequestCloseTimeout = 2 * time.Second
)

type Server struct {
	config               *ServerConfig
	runner               firewallRunner
	firewallVerified     verifiedFirewallState
	udpConn              net.PacketConn
	udpOnce              sync.Once
	listener             net.Listener
	httpServer           *http.Server
	http3Server          *http3.Server
	fingerprints         *fingerprint.Store
	listenerOnce         sync.Once
	interfaceLookup      func(string) (string, error)
	upstreamBreaker      *upstreamCircuitBreaker
	upstreamTransport    http.RoundTripper
	proxyErrorLogLimiter *proxyErrorLogLimiter
	activeUpstream       atomic.Int64
	activeRequests       atomic.Int64
	cancelRequests       context.CancelFunc
}

type ServerConfig struct {
	scheme          string
	altSvc          bool
	verbose         bool
	bindAddr        string
	bindPort        string
	redirPort       string
	protocols       *config.ProtocolSettings
	middleware      *middleware.Chain
	transparentPool *transparentTransportPool
	addressPairs    AddressPairResolution
	upstreamHeaders *atomic.Pointer[config.UpstreamHeaderSettings]
	// maxIdleConnsPerHost is how many idle connections to each site the
	// ordinary upstream transport keeps, 0 for the default.
	maxIdleConnsPerHost int
	// loadBalancer reports whether a peer is a layer 4 load balancer that may
	// set the client address with a PROXY protocol header.
	loadBalancer func(netip.Addr) bool
}

func NewServer(config *ServerConfig) *Server {
	server := &Server{
		config:               config,
		runner:               execFirewallRunner{},
		fingerprints:         fingerprint.NewStore(),
		interfaceLookup:      getInterfaceForIP,
		upstreamBreaker:      newUpstreamCircuitBreaker(2, time.Second),
		proxyErrorLogLimiter: newProxyErrorLogLimiter(2 * time.Second),
	}
	server.upstreamTransport = server.newUpstreamTransport()
	return server
}

func (s *Server) serve(server *http.Server, listener net.Listener, tlsConfig *tls.Config, errChan chan<- error) {
	listener = proxyProtocolListener{
		Listener:      listener,
		loadBalancer:  s.config.loadBalancer,
		headerTimeout: server.ReadTimeout,
	}

	if tlsConfig != nil {
		listener = ja4Listener{Listener: listener}
		listener = tls.NewListener(listener, tlsConfig)
	}

	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		errChan <- fmt.Errorf("[%s:%s] %s server failed: %w", s.config.bindAddr, s.config.bindPort, s.config.scheme, err)
	}
}

func (s *Server) serveHTTP3(server *http3.Server, conn net.PacketConn, errChan chan<- error) {
	if err := server.Serve(conn); err != nil &&
		!errors.Is(err, http.ErrServerClosed) &&
		!errors.Is(err, net.ErrClosed) {
		errChan <- fmt.Errorf("[%s:%s] http/3 server failed: %w", s.config.bindAddr, s.config.bindPort, err)
	}
}

func (s *Server) handleRequest(w http.ResponseWriter, r *http.Request) {
	s.activeRequests.Add(1)
	defer s.activeRequests.Add(-1)

	finishConnectionRequest := middleware.BeginConnectionRequest(r)
	defer finishConnectionRequest()

	r = r.WithContext(middleware.ContextWithUpstreamTelemetry(r.Context()))
	r = s.withJA4Fingerprint(r)
	r = s.withLoadBalancer(r)

	// Create the proxy handler that will be called after middleware processing
	proxyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHost := r.Host
		if host, _, err := net.SplitHostPort(r.Host); err == nil {
			proxyHost = host
		}
		if proxyHost == "" {
			// HTTP/1.0 clients such as load balancer health checks may omit
			// Host, but the upstream request needs one. The bind address
			// reaches the backend's default server, as the request would
			// without FlowGuard. It never carries FlowGuard's listen port, so
			// absolute URLs built from it do not point at that port.
			proxyHost = s.upstreamHost()
		}

		// Keep the requested host in the upstream URL for Host/SNI while
		// the transport dials the configured local upstream address.
		proxyTarget := &url.URL{
			Scheme: s.config.scheme,
			Host:   maybeFormatV6Addr(proxyHost),
		}

		proxy := s.createReverseProxyWithHost(proxyTarget, proxyHost)
		var upgradedBody io.ReadCloser
		modifyResponse := proxy.ModifyResponse
		proxy.ModifyResponse = func(resp *http.Response) error {
			if err := modifyResponse(resp); err != nil {
				return err
			}
			if resp.StatusCode == http.StatusSwitchingProtocols {
				upgradedBody = resp.Body
				if strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
					middleware.RecordWebSocketUpgrade(r, resp.Header)
				}
			}
			return nil
		}
		// ReverseProxy closes upgraded bodies asynchronously; finish telemetry before request logging.
		defer func() {
			if upgradedBody != nil {
				_ = upgradedBody.Close()
			}
		}()
		proxy.ServeHTTP(w, r)
	})

	// Let the middleware chain handle the request with the proxy as the final handler
	s.config.middleware.ServeHTTPWithHandler(w, r, proxyHandler)
}

func (s *Server) withJA4Fingerprint(r *http.Request) *http.Request {
	if middleware.GetJA4Fingerprint(r) != "" {
		return r
	}

	if conn, ok := r.Context().Value(ja4ConnContextKey{}).(*ja4Conn); ok {
		if ja4 := conn.JA4(); ja4 != "" {
			return middleware.WithJA4Fingerprint(r, ja4)
		}
	}

	// HTTP/3 connections carry their fingerprint in the connection context
	// (see http3ConnContext), and plain HTTP has none.
	return r
}

// withLoadBalancer records how a connection from a layer 4 load balancer set
// the client address. With a PROXY protocol header, the load balancer is the
// immediate proxy. Without one, on HTTPS, any forwarding headers came from the
// client: the load balancer forwards TLS that FlowGuard terminates, so it
// cannot have added them, even when it is a trusted proxy for plain HTTP.
func (s *Server) withLoadBalancer(r *http.Request) *http.Request {
	conn, ok := r.Context().Value(proxyProtocolConnContextKey{}).(*proxyProtocolConn)
	if !ok {
		return r
	}

	peer, headerUsed, ok := conn.loadBalancerPeer()
	switch {
	case !ok:
		return r
	case headerUsed:
		return middleware.WithProxyProtocolPeer(r, peer.String())
	case s.config.scheme == "https":
		return r.WithContext(middleware.ContextWithUntrustedForwardingHeaders(r.Context()))
	default:
		return r
	}
}

func (s *Server) resetListenerState() {
	s.listener = nil
	s.udpConn = nil
	s.listenerOnce = sync.Once{}
	s.udpOnce = sync.Once{}
}

// hasDuplicateHeaderValue reports whether a header value repeats. Headers
// rarely have more than a few values, so comparing them pairwise is cheaper
// than building a set.
func hasDuplicateHeaderValue(values []string) bool {
	if len(values) > 16 {
		return len(uniqueHeaderValues(values)) < len(values)
	}
	for i := 1; i < len(values); i++ {
		if slices.Contains(values[:i], values[i]) {
			return true
		}
	}
	return false
}

// uniqueHeaderValues returns values without repeats, in their original order.
func uniqueHeaderValues(values []string) []string {
	seen := make(map[string]bool, len(values))
	unique := make([]string, 0, len(values))
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			unique = append(unique, value)
		}
	}
	return unique
}

// reverseProxyBufferPool reuses the buffers response bodies are copied with,
// which ReverseProxy otherwise allocates for every response.
var reverseProxyBufferPool = &proxyBufferPool{}

type proxyBufferPool struct {
	pool sync.Pool
}

func (p *proxyBufferPool) Get() []byte {
	if buffer, ok := p.pool.Get().(*[]byte); ok {
		return *buffer
	}

	return make([]byte, 32*1024)
}

func (p *proxyBufferPool) Put(buffer []byte) {
	p.pool.Put(&buffer)
}

func (s *Server) createReverseProxyWithHost(target *url.URL, proxyHost string) *httputil.ReverseProxy {
	proxy := &httputil.ReverseProxy{
		ErrorLog:   newFilteredLogger(s.config.verbose),
		Transport:  s.ensureUpstreamTransport(),
		BufferPool: reverseProxyBufferPool,
		Rewrite: func(proxyRequest *httputil.ProxyRequest) {
			out := proxyRequest.Out
			out.URL.Host = maybeFormatV6Addr(proxyHost)
			out.URL.Scheme = target.Scheme
			out.URL.RawQuery = proxyRequest.In.URL.RawQuery
			out.Host = maybeFormatV6Addr(proxyHost)

			clientIP := canonicalRequestClientIP(proxyRequest.In)
			stripForwardingHeaders(out.Header)
			if clientIP != "" {
				out.Header.Set("X-Forwarded-For", clientIP)
				out.Header.Set("X-Real-IP", clientIP)
			}
			if proxyRequest.In.Host != "" {
				out.Header.Set("X-Forwarded-Host", proxyRequest.In.Host)
			}
			out.Header.Set("X-Forwarded-Proto", s.config.scheme)
			headers := s.upstreamHeaderSettings()
			if headers.StreamID {
				out.Header.Set("FG-Stream", middleware.GetStreamID(proxyRequest.In))
			}
			if headers.IPCountry {
				out.Header.Set("FG-IPCountry", clientCountryCode(proxyRequest.In))
			}
		},
	}

	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		if isUpstreamPolicyRejection(err) {
			if s.config.verbose {
				log.Printf("[upstream] [%s:%s] aborting request after source-specific rejection for %s: %v",
					s.config.bindAddr, s.config.bindPort, proxyHost, err)
			}
			middleware.RecordResponseStatus(r, statusRequestClosedByPolicy)
			// ErrAbortHandler closes HTTP/1 connections and resets only the
			// current HTTP/2 or HTTP/3 stream. This avoids disrupting unrelated
			// clients multiplexed through a trusted upstream proxy. quic-go uses
			// a non-retryable internal-error stream reset for this abort.
			panic(http.ErrAbortHandler)
		}

		if isClientAbortedProxyError(r, err) {
			if s.config.verbose {
				log.Printf("[proxy] [%s:%s] client aborted proxy request for %s: %v", s.config.bindAddr, s.config.bindPort, proxyHost, err)
			}
			w.WriteHeader(statusClientClosedRequest)
			return
		}

		if s.config.verbose {
			log.Printf("[proxy] [%s:%s] proxy error for %s: %v", s.config.bindAddr, s.config.bindPort, proxyHost, err)
		} else if !strings.Contains(err.Error(), "context canceled") {
			s.logProxyError(proxyHost, err)
		}

		if isUpstreamTimeout(err) {
			http.Error(w, "Gateway Timeout", http.StatusGatewayTimeout)
			return
		}

		http.Error(w, "Bad Gateway", http.StatusBadGateway)
	}

	proxy.ModifyResponse = func(resp *http.Response) error {
		// Remove headers we don't want to expose
		resp.Header.Del("Server")
		resp.Header.Del("X-Powered-By")

		// Remove duplicate headers with identical values
		for key, values := range resp.Header {
			if len(values) > 1 && hasDuplicateHeaderValue(values) {
				resp.Header[key] = uniqueHeaderValues(values)
			}
		}

		s.addAltSvcHeader(resp)

		// Add Via header to indicate proxying and our stream ID
		resp.Header.Add("Via", fmt.Sprintf("%d.%d flowguard", resp.ProtoMajor, resp.ProtoMinor))
		middleware.AddStreamIDHeader(resp.Header, resp.Request)

		return nil
	}

	if s.config.verbose {
		log.Printf("[proxy] [%s:%s] routing request for %s", s.config.bindAddr, s.config.bindPort, proxyHost)
	}

	return proxy
}

func (s *Server) upstreamHeaderSettings() config.UpstreamHeaderSettings {
	if s.config.upstreamHeaders != nil {
		if settings := s.config.upstreamHeaders.Load(); settings != nil {
			return *settings
		}
	}
	return config.DefaultUpstreamHeaderSettings()
}

// clientCountryCode returns the client's ISO 3166-1 alpha-2 country code, or
// "XX" when it is unknown.
func clientCountryCode(r *http.Request) string {
	if asn := middleware.GetClientASN(r); asn != nil && asn.CountryCode != "" {
		return strings.ToUpper(asn.CountryCode)
	}
	return "XX"
}

func stripForwardingHeaders(header http.Header) {
	for _, name := range []string{
		"Forwarded",
		"X-Forwarded-For",
		"X-Forwarded-Host",
		"X-Forwarded-Port",
		"X-Forwarded-Proto",
		"X-Real-IP",
		"X-Client-IP",
		"Client-IP",
		"True-Client-IP",
		"CF-Connecting-IP",
		"Fastly-Client-IP",
		"FG-Stream",
		"FG-IPCountry",
	} {
		header.Del(name)
	}
}

func canonicalRequestClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	if raw := middleware.GetClientIP(r); raw != "" {
		if addr, err := netip.ParseAddr(raw); err == nil {
			return addr.Unmap().String()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	return addr.Unmap().String()
}

func (s *Server) addAltSvcHeader(resp *http.Response) {
	if !s.shouldAdvertiseHTTP3AltSvc() {
		return
	}

	addAltSvcValue(resp.Header, fmt.Sprintf(`h3=":%s"; ma=86400`, s.config.publicHTTPSPort()))
}

func (s *Server) shouldAdvertiseHTTP3AltSvc() bool {
	return s.config.scheme == "https" && s.config.altSvc && s.config.resolvedProtocols().HTTP3
}

func (c *ServerConfig) publicHTTPSPort() string {
	if c.redirPort != "" {
		return c.redirPort
	}

	return c.bindPort
}

func (s *Server) Start(tlsConfig *tls.Config, errChan chan<- error) error {
	addr := fmt.Sprintf("%s:%s", maybeFormatV6Addr(s.config.bindAddr), s.config.bindPort)
	protocols := s.config.resolvedProtocols()
	tcpEnabled := protocols.HTTP1 || (tlsConfig != nil && protocols.HTTP2)
	udpEnabled := tlsConfig != nil && protocols.HTTP3
	tcpTLSConfig := s.tlsConfigWithJA4(tlsConfig, "t")

	if !tcpEnabled && !udpEnabled {
		return fmt.Errorf("[%s:%s] %s server has no enabled protocols", s.config.bindAddr, s.config.bindPort, s.config.scheme)
	}

	requestCtx, cancelRequests := context.WithCancel(context.Background())
	s.cancelRequests = cancelRequests

	s.httpServer = &http.Server{
		Addr:         addr,
		BaseContext:  func(net.Listener) context.Context { return requestCtx },
		Handler:      http.HandlerFunc(s.handleRequest),
		ErrorLog:     newFilteredLogger(s.config.verbose),
		TLSConfig:    tcpTLSConfig,
		Protocols:    httpServerProtocols(protocols, tcpTLSConfig != nil),
		ConnContext:  s.tcpConnContext,
		ReadTimeout:  300 * time.Second,
		IdleTimeout:  900 * time.Second,
		WriteTimeout: 300 * time.Second,
	}

	if s.config.verbose {
		log.Printf("[proxy] [%s:%s] Starting %s proxy server", s.config.bindAddr, s.config.bindPort, s.config.scheme)
	}

	if tcpEnabled {
		listener, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("[%s:%s] %s server failed: %w", s.config.bindAddr, s.config.bindPort, s.config.scheme, err)
		}

		s.listener = listener

		go s.serve(s.httpServer, listener, tcpTLSConfig, errChan)
	}

	if udpEnabled {
		udpConn, err := net.ListenPacket("udp", addr)
		if err != nil {
			if closeErr := s.CloseListener(); closeErr != nil {
				log.Printf("[proxy] [%s:%s] Error closing listener after HTTP/3 bind failure: %v", s.config.bindAddr, s.config.bindPort, closeErr)
			}

			s.resetListenerState()

			return fmt.Errorf("[%s:%s] http/3 server failed: %w", s.config.bindAddr, s.config.bindPort, err)
		}

		s.udpConn = udpConn
		s.http3Server = &http3.Server{
			Addr:        addr,
			Handler:     http.HandlerFunc(s.handleRequest),
			TLSConfig:   http3.ConfigureTLSConfig(s.tlsConfigWithJA4(tlsConfig, "q")),
			QUICConfig:  &quic.Config{},
			IdleTimeout: 900 * time.Second,
			ConnContext: s.http3ConnContext,
		}

		go s.serveHTTP3(s.http3Server, s.udpConn, errChan)
	}

	return nil
}

func (s *Server) tlsConfigWithJA4(tlsConfig *tls.Config, transport string) *tls.Config {
	if tlsConfig == nil {
		return nil
	}

	cfg := tlsConfig.Clone()
	getConfigForClient := cfg.GetConfigForClient
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		var config *tls.Config
		if getConfigForClient != nil {
			var err error
			config, err = getConfigForClient(hello)
			if err != nil {
				// The handshake fails, so no request needs its fingerprint.
				return nil, err
			}
		}
		s.recordJA4Fingerprint(hello, transport)
		return config, nil
	}

	return cfg
}

func (s *Server) recordJA4Fingerprint(hello *tls.ClientHelloInfo, transport string) {
	if hello == nil || hello.Conn == nil {
		return
	}

	ja4 := fingerprint.JA4FromClientHello(hello, transport)
	if ja4 == "" {
		return
	}

	if conn, ok := hello.Conn.(*ja4Conn); ok {
		conn.SetJA4(ja4)
		return
	}

	s.fingerprints.Set(hello.Conn.LocalAddr().String(), hello.Conn.RemoteAddr().String(), ja4)
}

func (s *Server) tcpConnContext(ctx context.Context, conn net.Conn) context.Context {
	ctx = middleware.ContextWithConnectionInfo(ctx)

	if tlsConn, ok := conn.(*tls.Conn); ok {
		conn = tlsConn.NetConn()
	}

	if ja4Conn, ok := conn.(*ja4Conn); ok {
		ctx = context.WithValue(ctx, ja4ConnContextKey{}, ja4Conn)
		conn = ja4Conn.Conn
	}

	if proxyProtocolConn, ok := conn.(*proxyProtocolConn); ok {
		ctx = context.WithValue(ctx, proxyProtocolConnContextKey{}, proxyProtocolConn)
	}

	return ctx
}

func (s *Server) http3ConnContext(ctx context.Context, conn *quic.Conn) context.Context {
	ctx = middleware.ContextWithConnectionInfo(ctx)

	if conn == nil {
		return ctx
	}

	// QUIC cannot carry a PROXY protocol header, and a load balancer that
	// forwards it cannot add forwarding headers inside it.
	if udpAddr, ok := conn.RemoteAddr().(*net.UDPAddr); ok && s.config.loadBalancer != nil &&
		s.config.loadBalancer(udpAddr.AddrPort().Addr().Unmap()) {
		ctx = middleware.ContextWithUntrustedForwardingHeaders(ctx)
	}

	localAddr := conn.LocalAddr().String()
	remoteAddr := conn.RemoteAddr().String()
	ja4 := s.fingerprints.Take(localAddr, remoteAddr)
	if ja4 == "" {
		return ctx
	}

	return middleware.ContextWithJA4Fingerprint(ctx, ja4)
}

// Shutdown stops accepting connections and lets in-flight requests finish until
// ctx is done. Connections still open after that are closed, including
// hijacked ones such as proxied WebSockets, which http.Server.Shutdown neither
// waits for nor closes.
func (s *Server) Shutdown(ctx context.Context) {
	if s.config.verbose {
		log.Printf("[proxy] [%s:%s] Request received to shutdown server", s.config.bindAddr, s.config.bindPort)
	}

	s.CleanupPortRedirect()
	s.closeUpstreamIdleConnections()

	// Drain HTTP/3 and HTTP/1.1+HTTP/2 concurrently so slow QUIC clients can't use
	// up the drain window before the TCP server starts draining.
	var wg sync.WaitGroup
	if http3Server := s.http3Server; http3Server != nil {
		wg.Go(func() {
			if err := http3Server.Shutdown(ctx); err != nil {
				log.Printf("[proxy] [%s:%s] Error shutting down HTTP/3 server: %v", s.config.bindAddr, s.config.bindPort, err)
				if closeErr := http3Server.Close(); closeErr != nil {
					log.Printf("[proxy] [%s:%s] Error closing HTTP/3 server: %v", s.config.bindAddr, s.config.bindPort, closeErr)
				}
			}
		})
	}

	httpShutdownErr := make(chan error, 1)
	if httpServer := s.httpServer; httpServer != nil {
		wg.Go(func() {
			err := httpServer.Shutdown(ctx)
			if err != nil {
				log.Printf("[proxy] [%s:%s] Error shutting down server: %v", s.config.bindAddr, s.config.bindPort, err)
				if closeErr := httpServer.Close(); closeErr != nil {
					log.Printf("[proxy] [%s:%s] Error closing server: %v", s.config.bindAddr, s.config.bindPort, closeErr)
				}
			}
			httpShutdownErr <- err
		})
	}
	wg.Wait()

	s.closeActiveRequests()

	if s.httpServer != nil {
		if err := <-httpShutdownErr; err == nil {
			if s.config.verbose {
				log.Printf("[proxy] [%s:%s] Proxy server stopped gracefully", s.config.bindAddr, s.config.bindPort)
			}
		}
	}

	// http.Server.Shutdown only closes listeners that Serve has started on, so
	// a shutdown right after Start would otherwise leave the listener open
	// until the serve goroutine runs.
	if err := s.CloseListener(); err != nil {
		log.Printf("[proxy] [%s:%s] Error closing listener: %v", s.config.bindAddr, s.config.bindPort, err)
	}

	s.http3Server = nil
	s.httpServer = nil
	s.resetListenerState()
}

// closeActiveRequests cancels the context of every request still running, which
// makes ReverseProxy close upgraded connections, and waits briefly for their
// handlers to return so their final log entries are recorded.
func (s *Server) closeActiveRequests() {
	if s.cancelRequests != nil {
		s.cancelRequests()
	}

	active := s.activeRequests.Load()
	if active == 0 {
		return
	}

	if s.config.verbose {
		log.Printf("[proxy] [%s:%s] Closing %d active long-lived requests", s.config.bindAddr, s.config.bindPort, active)
	}

	deadline := time.Now().Add(activeRequestCloseTimeout)
	for s.activeRequests.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	if remaining := s.activeRequests.Load(); remaining > 0 {
		log.Printf("[proxy] [%s:%s] %d requests still active after closing connections", s.config.bindAddr, s.config.bindPort, remaining)
	}
}

func (s *Server) CloseListener() error {
	var closeErr error

	s.listenerOnce.Do(func() {
		if s.listener != nil {
			if err := s.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				closeErr = errors.Join(closeErr, err)
			}
			s.listener = nil
		}
	})

	s.udpOnce.Do(func() {
		if s.udpConn != nil {
			if err := s.udpConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				closeErr = errors.Join(closeErr, err)
			}
			s.udpConn = nil
		}
	})

	return closeErr
}

func (c *ServerConfig) resolvedProtocols() config.ProtocolSettings {
	if c.protocols != nil {
		return *c.protocols
	}

	return config.DefaultProtocolSettings()
}

// filteredLogger wraps a logger and filters out TLS handshake errors when not in verbose mode
type filteredLogger struct {
	verbose bool
	logger  *log.Logger
}

func newFilteredLogger(verbose bool) *log.Logger {
	return log.New(&filteredLogger{
		verbose: verbose,
		logger:  log.Default(),
	}, "", 0)
}

var filteredMessageParts = []string{
	"H3_REQUEST_CANCELLED",
	"H3 error (0x0)",
	"Network blackhole detected",
	"received GOAWAY",
	"TLS handshake error",
	"error reading preface from client",
}

func (fl *filteredLogger) Write(p []byte) (n int, err error) {
	msg := string(p)

	// Only filter messages if not in verbose mode
	if !fl.verbose {
		// Check if the message contains any of the filtered parts
		for _, part := range filteredMessageParts {
			if strings.Contains(msg, part) {
				return len(p), nil // Pretend we wrote it but don't actually log
			}
		}
	}

	// Otherwise, pass through to the underlying logger
	return fl.logger.Writer().(io.Writer).Write(p)
}

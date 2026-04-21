package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"zero-trust/internal/cert"
	"zero-trust/internal/config"
	"zero-trust/internal/netstack"
	"zero-trust/internal/policy"
	"zero-trust/internal/proxy"
	"zero-trust/internal/tundev"
)

func main() {
	configPath := flag.String("config", "./configs/config.yaml", "path to config file")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "WARNING: config load failed (%s): %v, using defaults\n", *configPath, err)
		cfg = config.Defaults()
	}

	logger := setupLogger(cfg)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	ca, err := setupCA(cfg)
	if err != nil {
		logger.Error("CA setup failed", "err", err)
		os.Exit(1)
	}
	logger.Info("CA ready", "cert", cfg.CA.CertPath)

	cacheTTL, _ := time.ParseDuration(cfg.Proxy.CertCacheTTL)
	if cacheTTL == 0 {
		cacheTTL = 1 * time.Hour
	}
	certCache := cert.NewCertCache(ca, cacheTTL)

	// Policy engine
	pep := setupPolicy(cfg, logger)

	// Dialer + handlers
	connTimeout, _ := time.ParseDuration(cfg.Proxy.ConnectTimeout)
	if connTimeout == 0 {
		connTimeout = 10 * time.Second
	}
	dialer := proxy.NewRealDialer(connTimeout)

	switch strings.ToLower(cfg.Proxy.Mode) {
	case "tun":
		runTUNMode(ctx, cfg, certCache, pep, dialer, logger)
	default:
		runLocalMode(ctx, cfg, certCache, pep, dialer, logger)
	}
}

// runLocalMode starts an HTTP CONNECT proxy on a local TCP port.
// No TUN, no sudo required. Test with:
//
//	curl -x http://localhost:8080 http://example.com
//	curl -x http://localhost:8080 --cacert ./certs/ca.crt https://example.com
func runLocalMode(ctx context.Context, cfg *config.Config, certCache *cert.CertCache, pep *policy.PEP, dialer *proxy.RealDialer, logger *slog.Logger) {
	addr := cfg.Proxy.ListenAddr
	if addr == "" {
		addr = ":8080"
	}

	server := &http.Server{
		Addr: addr,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				handleConnect(w, r, certCache, pep, dialer, logger)
			} else {
				handleHTTPForward(w, r, pep, dialer, logger)
			}
		}),
	}

	go func() {
		<-ctx.Done()
		server.Shutdown(context.Background())
	}()

	logger.Info("=== Zero Trust Proxy (local mode) ===",
		"listen", addr,
		"mode", "explicit HTTP proxy")
	logger.Info("Test commands:",
		"http", fmt.Sprintf("curl -x http://localhost%s http://example.com", addr),
		"https", fmt.Sprintf("curl -x http://localhost%s --cacert ./certs/ca.crt https://example.com", addr))

	if err := server.ListenAndServe(); err != http.ErrServerClosed {
		logger.Error("server error", "err", err)
	}
	logger.Info("shutting down")
}

// handleConnect handles HTTPS proxy via CONNECT method.
// Client sends CONNECT host:443, we hijack the connection and do TLS MITM.
func handleConnect(w http.ResponseWriter, r *http.Request, certCache *cert.CertCache, pep *policy.PEP, dialer *proxy.RealDialer, logger *slog.Logger) {
	host := r.Host
	if !strings.Contains(host, ":") {
		host = host + ":443"
	}

	hostname, port, _ := net.SplitHostPort(host)

	// Connection-level policy check
	if pep != nil {
		dst := &net.TCPAddr{IP: net.ParseIP(hostname), Port: atoiSafe(port)}
		decision, _ := pep.EvaluateConnection(r.RemoteAddr, dst, hostname)
		if decision == policy.Deny {
			logger.Warn("CONNECT denied by policy", "host", host)
			http.Error(w, "Forbidden by policy", http.StatusForbidden)
			return
		}
	}

	// Connect to real server
	serverConn, err := dialer.DialContext(r.Context(), "tcp", host)
	if err != nil {
		logger.Error("CONNECT upstream dial failed", "host", host, "err", err)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}

	// Tell client CONNECT is OK
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		logger.Error("hijack not supported")
		serverConn.Close()
		return
	}

	w.WriteHeader(http.StatusOK)
	clientConn, clientBuf, err := hijacker.Hijack()
	if err != nil {
		logger.Error("hijack failed", "err", err)
		serverConn.Close()
		return
	}
	clientBuf.Flush()

	// Now clientConn is a raw TCP connection.
	// Client will start TLS ClientHello next.
	// We do MITM: act as TLS server to client, TLS client to server.

	var sni string
	tlsConfig := &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			sni = hello.ServerName
			if sni == "" {
				sni = hostname
			}
			logger.Info("TLS ClientHello", "sni", sni, "host", host)
			return certCache.GetOrCreate(sni)
		},
		NextProtos: []string{"h2", "http/1.1"},
	}

	clientTLS := tls.Server(clientConn, tlsConfig)
	if err := clientTLS.Handshake(); err != nil {
		logger.Error("client TLS handshake failed", "err", err, "host", host)
		clientConn.Close()
		serverConn.Close()
		return
	}

	negotiatedProto := clientTLS.ConnectionState().NegotiatedProtocol
	logger.Info("TLS MITM established",
		"sni", sni,
		"alpn", negotiatedProto,
		"host", host)

	// TLS to real server
	serverTLSConfig := &tls.Config{
		ServerName: sni,
		NextProtos: []string{negotiatedProto},
	}
	serverTLS := tls.Client(serverConn, serverTLSConfig)
	if err := serverTLS.Handshake(); err != nil {
		logger.Error("server TLS handshake failed", "err", err, "host", host)
		clientTLS.Close()
		clientConn.Close()
		serverConn.Close()
		return
	}

	logger.Info("upstream TLS established",
		"host", host,
		"server_alpn", serverTLS.ConnectionState().NegotiatedProtocol)

	// Proxy HTTP over decrypted connections
	switch negotiatedProto {
	case "h2":
		proxy.HandleHTTP2Conn(clientTLS, serverTLS, sni, logger)
	default:
		proxy.HandleHTTP1Conn(clientTLS, serverTLS, sni, pep, logger)
	}

	clientTLS.Close()
	serverTLS.Close()
}

// handleHTTPForward handles plain HTTP requests (non-CONNECT).
func handleHTTPForward(w http.ResponseWriter, r *http.Request, pep *policy.PEP, dialer *proxy.RealDialer, logger *slog.Logger) {
	if pep != nil {
		decision, _ := pep.EvaluateHTTP(r, r.RemoteAddr, nil, "", 0, "")
		if decision == policy.Deny {
			logger.Warn("HTTP request denied by policy", "host", r.Host, "path", r.URL.Path)
			http.Error(w, "Forbidden by policy", http.StatusForbidden)
			return
		}
	}

	logger.Info("HTTP request",
		"method", r.Method,
		"host", r.Host,
		"path", r.URL.Path,
		"user_agent", r.UserAgent())

	rp := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = "http"
			if req.URL.Host == "" {
				req.URL.Host = req.Host
			}
			req.RequestURI = ""
		},
		Transport: &http.Transport{
			DialContext: dialer.DialContext,
		},
		ModifyResponse: func(resp *http.Response) error {
			logger.Info("HTTP response",
				"status", resp.StatusCode,
				"host", r.Host,
				"path", r.URL.Path,
				"content_type", resp.Header.Get("Content-Type"))
			return nil
		},
	}
	rp.ServeHTTP(w, r)
}

// runTUNMode starts the transparent proxy via TUN device.
func runTUNMode(ctx context.Context, cfg *config.Config, certCache *cert.CertCache, pep *policy.PEP, dialer *proxy.RealDialer, logger *slog.Logger) {
	dev, err := tundev.NewNamedDevice(cfg.TUN.Name)
	if err != nil {
		logger.Error("TUN device creation failed", "err", err)
		os.Exit(1)
	}
	defer dev.Close()
	logger.Info("TUN device created", "name", dev.Name())

	mtu := uint32(cfg.TUN.MTU)
	if mtu == 0 {
		mtu = 1500
	}
	bridge := tundev.NewBridge(dev, mtu, 512, logger)

	passthrough := proxy.NewPassthroughHandler(dialer, logger)
	tlsMITM := proxy.NewTLSMITMHandler(certCache, dialer, pep, logger)
	udpFwd := proxy.NewUDPForwarder(logger)

	dispatcher := proxy.NewDispatcher(
		tlsMITM.Handle,
		func(pc *proxy.PeekConn, dst net.TCPAddr) {
			proxy.HandlePlainHTTP(pc, dst, dialer, logger)
		},
		passthrough.Handle,
		logger,
	)

	tunIP := net.ParseIP(cfg.TUN.IP)
	if tunIP == nil {
		tunIP = net.IPv4(10, 0, 0, 1)
	}
	_, err = netstack.NewStack(
		bridge.Endpoint(),
		tunIP,
		func(conn net.Conn, dst net.TCPAddr) { dispatcher.Handle(conn, dst) },
		func(conn net.Conn, dst net.UDPAddr) { udpFwd.Handle(conn, dst) },
	)
	if err != nil {
		logger.Error("netstack creation failed", "err", err)
		os.Exit(1)
	}

	go bridge.InboundLoop(ctx)
	go bridge.OutboundLoop(ctx)

	logger.Info("=== Zero Trust Proxy (TUN mode) ===",
		"tun", dev.Name(), "ip", tunIP.String())
	logTUNSetupHints(cfg, dev.Name(), tunIP, logger)

	<-ctx.Done()
	logger.Info("shutting down")
}

func setupCA(cfg *config.Config) (*cert.CA, error) {
	for _, path := range []string{cfg.CA.CertPath, cfg.CA.KeyPath} {
		if dir := filepath.Dir(path); dir != "" {
			if err := os.MkdirAll(dir, 0755); err != nil {
				return nil, fmt.Errorf("create CA dir: %w", err)
			}
		}
	}

	if cfg.CA.AutoGenerate {
		return cert.LoadOrGenerate(cfg.CA.CertPath, cfg.CA.KeyPath)
	}

	return cert.LoadCA(cfg.CA.CertPath, cfg.CA.KeyPath)
}

func logTUNSetupHints(cfg *config.Config, devName string, tunIP net.IP, logger *slog.Logger) {
	switch runtime.GOOS {
	case "darwin":
		logger.Info("Setup:",
			"1", "sudo ifconfig "+devName+" "+tunIP.String()+" "+tunIP.String()+" up",
			"2", "sudo ./scripts/setup-tun.sh "+devName)
	case "linux":
		logger.Info("Linux host deployment",
			"tun", devName,
			"hint", "use deploy/linux assets with wg-quick@wg0, ztproxy.service, and ztproxy-route.service")
	default:
		logger.Info("TUN device requires host-specific routing setup",
			"tun", devName,
			"ip", tunIP.String())
	}

	if cfg.TUN.Name != "" && cfg.TUN.Name != devName {
		logger.Warn("requested TUN name did not match created device", "requested", cfg.TUN.Name, "created", devName)
	}
}

func setupLogger(cfg *config.Config) *slog.Logger {
	var logLevel slog.Level
	switch cfg.Log.Level {
	case "debug":
		logLevel = slog.LevelDebug
	case "warn":
		logLevel = slog.LevelWarn
	case "error":
		logLevel = slog.LevelError
	default:
		logLevel = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: logLevel}
	var handler slog.Handler
	if cfg.Log.Format == "json" {
		handler = slog.NewJSONHandler(os.Stderr, opts)
	} else {
		handler = slog.NewTextHandler(os.Stderr, opts)
	}
	return slog.New(handler)
}

func setupPolicy(cfg *config.Config, logger *slog.Logger) *policy.PEP {
	rules, err := policy.LoadRules(cfg.Policy.RulesPath)
	if err != nil {
		logger.Warn("policy rules not loaded", "err", err)
	} else {
		logger.Info("policy rules loaded", "count", len(rules))
	}
	defaultAct := policy.ParseDecision(cfg.Policy.DefaultAction)
	return policy.NewPEP(policy.NewPDP(rules, defaultAct))
}

func atoiSafe(s string) int {
	n := 0
	for _, c := range s {
		if c >= '0' && c <= '9' {
			n = n*10 + int(c-'0')
		}
	}
	return n
}

// compile-time check that we use all imports
var _ = io.Copy

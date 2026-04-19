package proxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"

	"zero-trust/internal/cert"
	"zero-trust/internal/policy"
)

type TLSMITMHandler struct {
	certCache *cert.CertCache
	dialer    *RealDialer
	pep       *policy.PEP
	logger    *slog.Logger
}

func NewTLSMITMHandler(certCache *cert.CertCache, dialer *RealDialer, pep *policy.PEP, logger *slog.Logger) *TLSMITMHandler {
	return &TLSMITMHandler{
		certCache: certCache,
		dialer:    dialer,
		pep:       pep,
		logger:    logger,
	}
}

func (h *TLSMITMHandler) Handle(pc *PeekConn, dst net.TCPAddr) {
	defer pc.Close()

	var sni string

	tlsConfig := &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			sni = hello.ServerName
			if sni == "" {
				sni = dst.IP.String()
			}
			h.logger.Info("TLS ClientHello",
				"sni", sni,
				"dst", dst.String(),
				"alpn", hello.SupportedProtos)
			return h.certCache.GetOrCreate(sni)
		},
		NextProtos: []string{"h2", "http/1.1"},
	}

	// TLS handshake with client (we act as TLS server)
	clientTLS := tls.Server(pc, tlsConfig)
	if err := clientTLS.Handshake(); err != nil {
		h.logger.Error("client TLS handshake failed", "err", err, "dst", dst.String())
		return
	}
	defer clientTLS.Close()

	// Connection-level policy check (SNI-based)
	if h.pep != nil {
		decision, reqCtx := h.pep.EvaluateConnection(pc.RemoteAddr(), &dst, sni)
		h.logger.Info("connection policy",
			"decision", decision.String(),
			"sni", reqCtx.SNI,
			"src", reqCtx.SourceIP,
			"dst", fmt.Sprintf("%s:%d", reqCtx.DestinationIP, reqCtx.DestPort))
		if decision == policy.Deny {
			h.logger.Warn("connection denied by policy", "sni", sni)
			return
		}
	}

	clientState := clientTLS.ConnectionState()
	negotiatedProto := clientState.NegotiatedProtocol

	h.logger.Info("TLS session established with client",
		"sni", sni,
		"alpn", negotiatedProto,
		"tls_version", fmt.Sprintf("0x%04x", clientState.Version))

	// Connect to real server via TLS
	serverAddr := net.JoinHostPort(sni, fmt.Sprintf("%d", dst.Port))
	if dst.Port == 0 {
		serverAddr = net.JoinHostPort(sni, "443")
	}

	serverTLSConfig := &tls.Config{
		ServerName: sni,
		NextProtos: []string{negotiatedProto},
	}

	ctx := context.Background()
	rawConn, err := h.dialer.DialContext(ctx, "tcp", serverAddr)
	if err != nil {
		h.logger.Error("upstream dial failed", "addr", serverAddr, "err", err)
		return
	}

	serverTLS := tls.Client(rawConn, serverTLSConfig)
	if err := serverTLS.Handshake(); err != nil {
		h.logger.Error("server TLS handshake failed", "addr", serverAddr, "err", err)
		rawConn.Close()
		return
	}
	defer serverTLS.Close()

	h.logger.Info("TLS session established with server",
		"addr", serverAddr,
		"server_alpn", serverTLS.ConnectionState().NegotiatedProtocol)

	// Dispatch based on negotiated ALPN
	switch negotiatedProto {
	case "h2":
		handleHTTP2(clientTLS, serverTLS, sni, h.dialer, h.logger)
	default:
		handleHTTP1(clientTLS, serverTLS, sni, h.logger)
	}
}

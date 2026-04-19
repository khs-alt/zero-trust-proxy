package proxy

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"

	"golang.org/x/net/http2"
)

// handleHTTP2 proxies HTTP/2 traffic using http2.Server and httputil.ReverseProxy.
func handleHTTP2(clientTLS, serverTLS *tls.Conn, hostname string, dialer *RealDialer, logger *slog.Logger) {
	// Transport that reuses the already-established server TLS connection
	h2Transport := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			return serverTLS, nil
		},
	}

	reverseProxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = "https"
			req.URL.Host = hostname
			req.Host = hostname

			logger.Info("HTTP/2 request",
				"method", req.Method,
				"host", hostname,
				"path", req.URL.Path,
				"content_length", req.ContentLength,
				"user_agent", req.UserAgent(),
			)
		},
		Transport: h2Transport,
		ModifyResponse: func(resp *http.Response) error {
			logger.Info("HTTP/2 response",
				"status", resp.StatusCode,
				"host", hostname,
				"path", resp.Request.URL.Path,
				"content_length", resp.ContentLength,
				"content_type", resp.Header.Get("Content-Type"),
			)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			logger.Error("HTTP/2 proxy error", "err", err, "host", hostname, "path", r.URL.Path)
			w.WriteHeader(http.StatusBadGateway)
		},
	}

	h2Server := &http2.Server{}
	h2Server.ServeConn(clientTLS, &http2.ServeConnOpts{
		Handler: reverseProxy,
	})
}

// HandleHTTP2Conn is the exported version for use from main (local mode).
func HandleHTTP2Conn(clientTLS, serverTLS net.Conn, hostname string, logger *slog.Logger) {
	h2Transport := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			return serverTLS, nil
		},
	}

	reverseProxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = "https"
			req.URL.Host = hostname
			req.Host = hostname

			logger.Info("HTTP/2 request",
				"method", req.Method,
				"host", hostname,
				"path", req.URL.Path,
				"user_agent", req.UserAgent(),
			)
		},
		Transport: h2Transport,
		ModifyResponse: func(resp *http.Response) error {
			logger.Info("HTTP/2 response",
				"status", resp.StatusCode,
				"host", hostname,
				"path", resp.Request.URL.Path,
				"content_type", resp.Header.Get("Content-Type"),
			)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			logger.Error("HTTP/2 proxy error", "err", err)
			w.WriteHeader(http.StatusBadGateway)
		},
	}

	h2Server := &http2.Server{}
	h2Server.ServeConn(clientTLS, &http2.ServeConnOpts{
		Handler: reverseProxy,
	})
}

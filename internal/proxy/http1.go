package proxy

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"

	"zero-trust/internal/policy"
)

// handleHTTP1 proxies HTTP/1.1 traffic between decrypted client and server connections.
func handleHTTP1(clientConn, serverConn net.Conn, hostname string, logger *slog.Logger) {
	clientReader := bufio.NewReader(clientConn)
	serverReader := bufio.NewReader(serverConn)

	for {
		req, err := http.ReadRequest(clientReader)
		if err != nil {
			if err != io.EOF {
				logger.Debug("read request ended", "err", err, "host", hostname)
			}
			return
		}

		logger.Info("HTTP/1.1 request",
			"method", req.Method,
			"host", hostname,
			"uri", req.RequestURI,
			"content_length", req.ContentLength,
			"user_agent", req.UserAgent(),
		)

		if err := req.Write(serverConn); err != nil {
			logger.Error("forward request failed", "err", err, "host", hostname)
			return
		}

		resp, err := http.ReadResponse(serverReader, req)
		if err != nil {
			logger.Error("read response failed", "err", err, "host", hostname)
			return
		}

		logger.Info("HTTP/1.1 response",
			"status", resp.StatusCode,
			"host", hostname,
			"uri", req.RequestURI,
			"content_length", resp.ContentLength,
			"content_type", resp.Header.Get("Content-Type"),
		)

		if err := resp.Write(clientConn); err != nil {
			logger.Error("forward response failed", "err", err, "host", hostname)
			resp.Body.Close()
			return
		}
		resp.Body.Close()

		if resp.Close || req.Close {
			return
		}
	}
}

// HandleHTTP1Conn is the exported version for use from main (local mode).
func HandleHTTP1Conn(clientConn, serverConn net.Conn, hostname string, pep *policy.PEP, logger *slog.Logger) {
	clientReader := bufio.NewReader(clientConn)
	serverReader := bufio.NewReader(serverConn)

	for {
		req, err := http.ReadRequest(clientReader)
		if err != nil {
			if err != io.EOF {
				logger.Debug("read request ended", "err", err, "host", hostname)
			}
			return
		}

		// Per-request policy check
		if pep != nil {
			decision, _ := pep.EvaluateHTTP(req, clientConn.RemoteAddr(), serverConn.RemoteAddr(), hostname, 0, "")
			if decision == policy.Deny {
				logger.Warn("request denied by policy",
					"host", hostname, "path", req.URL.Path, "method", req.Method)
				resp := &http.Response{
					StatusCode: http.StatusForbidden,
					ProtoMajor: 1, ProtoMinor: 1,
					Header: http.Header{"Content-Type": {"text/plain"}},
					Body:   io.NopCloser(io.LimitReader(nil, 0)),
				}
				resp.Write(clientConn)
				return
			}
		}

		logger.Info("HTTPS request",
			"method", req.Method,
			"host", hostname,
			"path", req.URL.Path,
			"user_agent", req.UserAgent(),
		)

		if err := req.Write(serverConn); err != nil {
			logger.Error("forward request failed", "err", err, "host", hostname)
			return
		}

		resp, err := http.ReadResponse(serverReader, req)
		if err != nil {
			logger.Error("read response failed", "err", err, "host", hostname)
			return
		}

		logger.Info("HTTPS response",
			"status", resp.StatusCode,
			"host", hostname,
			"path", req.URL.Path,
			"content_type", resp.Header.Get("Content-Type"),
		)

		if err := resp.Write(clientConn); err != nil {
			logger.Error("forward response failed", "err", err, "host", hostname)
			resp.Body.Close()
			return
		}
		resp.Body.Close()

		if resp.Close || req.Close {
			return
		}
	}
}

// HandlePlainHTTP handles non-TLS HTTP connections from the dispatcher (TUN mode).
func HandlePlainHTTP(pc *PeekConn, dst net.TCPAddr, dialer *RealDialer, logger *slog.Logger) {
	defer pc.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	upstream, err := dialer.DialContext(ctx, "tcp", dst.String())
	if err != nil {
		logger.Error("HTTP upstream dial failed", "dst", dst.String(), "err", err)
		return
	}
	defer upstream.Close()

	handleHTTP1(pc, upstream, dst.IP.String(), logger)
}

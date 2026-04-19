package proxy

import (
	"context"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"
)

type PassthroughHandler struct {
	dialer *RealDialer
	logger *slog.Logger
}

func NewPassthroughHandler(dialer *RealDialer, logger *slog.Logger) *PassthroughHandler {
	return &PassthroughHandler{dialer: dialer, logger: logger}
}

func (h *PassthroughHandler) Handle(pc *PeekConn, dst net.TCPAddr) {
	defer pc.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	upstream, err := h.dialer.DialContext(ctx, "tcp", dst.String())
	if err != nil {
		h.logger.Error("passthrough dial failed", "dst", dst.String(), "err", err)
		return
	}
	defer upstream.Close()

	h.logger.Info("passthrough established", "dst", dst.String())

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(upstream, pc)
	}()
	go func() {
		defer wg.Done()
		io.Copy(pc.Conn, upstream)
	}()
	wg.Wait()
}

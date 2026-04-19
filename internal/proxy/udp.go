package proxy

import (
	"log/slog"
	"net"
	"time"
)

type UDPForwarder struct {
	logger *slog.Logger
}

func NewUDPForwarder(logger *slog.Logger) *UDPForwarder {
	return &UDPForwarder{logger: logger}
}

func (f *UDPForwarder) Handle(clientConn net.Conn, dst net.UDPAddr) {
	defer clientConn.Close()

	upstream, err := net.DialUDP("udp", nil, &dst)
	if err != nil {
		f.logger.Error("UDP upstream dial failed", "dst", dst.String(), "err", err)
		return
	}
	defer upstream.Close()

	f.logger.Debug("UDP session", "dst", dst.String())

	done := make(chan struct{})

	// client -> upstream
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			clientConn.SetReadDeadline(time.Now().Add(30 * time.Second))
			n, err := clientConn.Read(buf)
			if err != nil {
				return
			}
			upstream.Write(buf[:n])
		}
	}()

	// upstream -> client
	buf := make([]byte, 4096)
	for {
		upstream.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, err := upstream.Read(buf)
		if err != nil {
			break
		}
		clientConn.Write(buf[:n])
	}
	<-done
}

package proxy

import (
	"bufio"
	"log/slog"
	"net"
	"strings"
)

// PeekConn wraps a net.Conn with a bufio.Reader for non-destructive peeking.
type PeekConn struct {
	net.Conn
	reader *bufio.Reader
}

func NewPeekConn(conn net.Conn, bufSize int) *PeekConn {
	return &PeekConn{
		Conn:   conn,
		reader: bufio.NewReaderSize(conn, bufSize),
	}
}

func (c *PeekConn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}

func (c *PeekConn) Peek(n int) ([]byte, error) {
	return c.reader.Peek(n)
}

type Protocol int

const (
	ProtoTLS Protocol = iota
	ProtoHTTP
	ProtoOther
)

func (p Protocol) String() string {
	switch p {
	case ProtoTLS:
		return "TLS"
	case ProtoHTTP:
		return "HTTP"
	default:
		return "Other"
	}
}

// DetectProtocol inspects the first bytes of a connection to determine
// the application protocol, independent of port number.
func DetectProtocol(pc *PeekConn) Protocol {
	head, err := pc.Peek(8)
	if err != nil {
		head, err = pc.Peek(3)
		if err != nil {
			return ProtoOther
		}
	}

	// TLS: ContentType=Handshake(0x16), major version=0x03
	if len(head) >= 2 && head[0] == 0x16 && head[1] == 0x03 {
		return ProtoTLS
	}

	// HTTP: starts with a known HTTP method
	s := strings.ToUpper(string(head))
	methods := []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "PATCH ", "OPTIONS ", "CONNECT "}
	for _, m := range methods {
		if len(s) >= len(m) && s[:len(m)] == m {
			return ProtoHTTP
		}
	}

	return ProtoOther
}

type Dispatcher struct {
	tlsHandler         func(pc *PeekConn, dst net.TCPAddr)
	httpHandler        func(pc *PeekConn, dst net.TCPAddr)
	passthroughHandler func(pc *PeekConn, dst net.TCPAddr)
	logger             *slog.Logger
}

func NewDispatcher(
	tlsH func(*PeekConn, net.TCPAddr),
	httpH func(*PeekConn, net.TCPAddr),
	passH func(*PeekConn, net.TCPAddr),
	logger *slog.Logger,
) *Dispatcher {
	return &Dispatcher{
		tlsHandler:         tlsH,
		httpHandler:        httpH,
		passthroughHandler: passH,
		logger:             logger,
	}
}

func (d *Dispatcher) Handle(conn net.Conn, dst net.TCPAddr) {
	pc := NewPeekConn(conn, 4096)
	proto := DetectProtocol(pc)

	d.logger.Debug("protocol detected",
		"proto", proto.String(),
		"dst", dst.String(),
		"src", conn.RemoteAddr().String())

	switch proto {
	case ProtoTLS:
		d.tlsHandler(pc, dst)
	case ProtoHTTP:
		d.httpHandler(pc, dst)
	default:
		d.passthroughHandler(pc, dst)
	}
}

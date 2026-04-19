package policy

import (
	"net"
	"net/http"
	"time"
)

// PIP (Policy Information Point) gathers context from the request.
type PIP struct{}

func (p *PIP) BuildContext(
	req *http.Request,
	srcAddr, dstAddr interface{},
	sni string,
	tlsVersion uint16,
	alpn string,
) RequestContext {
	ctx := RequestContext{
		Timestamp:    time.Now(),
		SNI:          sni,
		TLSVersion:   tlsVersion,
		ALPNProtocol: alpn,
	}

	// srcAddr can be net.Addr, *net.TCPAddr, or string
	switch v := srcAddr.(type) {
	case *net.TCPAddr:
		ctx.SourceIP = v.IP.String()
	case net.Addr:
		host, _, _ := net.SplitHostPort(v.String())
		ctx.SourceIP = host
	case string:
		host, _, _ := net.SplitHostPort(v)
		if host == "" {
			host = v
		}
		ctx.SourceIP = host
	}

	switch v := dstAddr.(type) {
	case *net.TCPAddr:
		ctx.DestinationIP = v.IP.String()
		ctx.DestPort = v.Port
	case net.Addr:
		host, port, _ := net.SplitHostPort(v.String())
		ctx.DestinationIP = host
		ctx.DestPort = atoiSafe(port)
	case string:
		host, port, _ := net.SplitHostPort(v)
		ctx.DestinationIP = host
		ctx.DestPort = atoiSafe(port)
	}

	if req != nil {
		ctx.Method = req.Method
		ctx.Host = req.Host
		ctx.Path = req.URL.Path
		ctx.Headers = req.Header
		ctx.ContentType = req.Header.Get("Content-Type")
		ctx.ContentLength = req.ContentLength
	}

	if ctx.Host == "" && sni != "" {
		ctx.Host = sni
	}

	return ctx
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

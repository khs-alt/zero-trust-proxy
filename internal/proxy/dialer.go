package proxy

import (
	"context"
	"net"
	"time"
)

// RealDialer dials connections via the host's real network interface,
// bypassing the TUN device to avoid routing loops.
type RealDialer struct {
	dialer *net.Dialer
}

func NewRealDialer(timeout time.Duration) *RealDialer {
	return &RealDialer{
		dialer: &net.Dialer{Timeout: timeout},
	}
}

func (d *RealDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.dialer.DialContext(ctx, network, address)
}

func (d *RealDialer) DialUDP(network string, laddr *net.UDPAddr, raddr *net.UDPAddr) (*net.UDPConn, error) {
	return net.DialUDP(network, laddr, raddr)
}

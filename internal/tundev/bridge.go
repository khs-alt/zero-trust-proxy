package tundev

import (
	"context"
	"log/slog"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Bridge shuttles packets between a TUN device and a gVisor channel.Endpoint.
type Bridge struct {
	dev    *Device
	chanEP *channel.Endpoint
	logger *slog.Logger
	mtu    uint32
}

func NewBridge(dev *Device, mtu uint32, queueSize int, logger *slog.Logger) *Bridge {
	ep := channel.New(queueSize, mtu, "")
	return &Bridge{dev: dev, chanEP: ep, logger: logger, mtu: mtu}
}

func (b *Bridge) Endpoint() stack.LinkEndpoint {
	return b.chanEP
}

// InboundLoop reads raw IP packets from TUN and injects them into netstack.
func (b *Bridge) InboundLoop(ctx context.Context) {
	buf := make([]byte, b.mtu+64)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		n, err := b.dev.Read(buf)
		if err != nil {
			b.logger.Error("TUN read error", "err", err)
			return
		}
		if n == 0 {
			continue
		}

		pkt := buf[:n]

		var proto tcpip.NetworkProtocolNumber
		version := pkt[0] >> 4
		switch version {
		case 4:
			proto = header.IPv4ProtocolNumber
		case 6:
			proto = header.IPv6ProtocolNumber
		default:
			b.logger.Warn("unknown IP version", "version", version)
			continue
		}

		pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(append([]byte(nil), pkt...)),
		})
		b.chanEP.InjectInbound(proto, pkb)
		pkb.DecRef()
	}
}

// OutboundLoop reads packets from netstack and writes them to TUN.
func (b *Bridge) OutboundLoop(ctx context.Context) {
	for {
		pkb := b.chanEP.ReadContext(ctx)
		if pkb == nil {
			return
		}

		views := pkb.AsSlices()
		var data []byte
		for _, v := range views {
			data = append(data, v...)
		}

		if _, err := b.dev.Write(data); err != nil {
			b.logger.Error("TUN write error", "err", err)
		}
		pkb.DecRef()
	}
}

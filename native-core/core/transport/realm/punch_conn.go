package realm

import (
	"net"
	"net/netip"
	"sync"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/shenaba/2s-ui/core/transport/realm/internal/stun"
)

type PunchPacketEvent struct {
	AttemptID  string
	From       netip.AddrPort
	PacketInfo PacketInfo
	Type       byte
}

type STUNPacketEvent struct {
	Message *stun.Message
	Address netip.AddrPort
}

type PunchPacketConn struct {
	net.PacketConn
	transport  PacketTransport
	access     sync.RWMutex
	attempts   map[string]PunchMetadata
	events     chan PunchPacketEvent
	stunEvents chan STUNPacketEvent
}

func NewPunchPacketConn(conn net.PacketConn) *PunchPacketConn {
	return &PunchPacketConn{
		PacketConn: conn,
		attempts:   make(map[string]PunchMetadata),
		events:     make(chan PunchPacketEvent, eventBufferSize),
		stunEvents: make(chan STUNPacketEvent, eventBufferSize),
	}
}

func (c *PunchPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if c.transport != nil {
		return c.transport.WriteTo(b, addr)
	}
	return c.PacketConn.WriteTo(b, addr)
}

func (c *PunchPacketConn) WritePacket(b []byte, addr net.Addr, info PacketInfo) (int, error) {
	if c.transport != nil {
		return c.transport.WritePacket(b, addr, info)
	}
	return c.PacketConn.WriteTo(b, addr)
}

func (c *PunchPacketConn) InterceptPacket(b []byte, addr net.Addr, info PacketInfo) bool {
	if stun.IsMessage(b) {
		message, decodeErr := stun.Decode(append([]byte(nil), b...))
		address := M.SocksaddrFromNet(addr).Unwrap().AddrPort()
		if decodeErr == nil && address.IsValid() {
			select {
			case c.stunEvents <- STUNPacketEvent{Message: message, Address: address}:
			default:
			}
		}
		return true
	}
	c.access.RLock()
	defer c.access.RUnlock()
	if len(c.attempts) == 0 {
		return false
	}
	from := M.SocksaddrFromNet(addr).Unwrap().AddrPort()
	for attemptID, metadata := range c.attempts {
		packetType, decodeErr := DecodePunchPacket(b, metadata)
		if decodeErr != nil {
			continue
		}
		if from.IsValid() {
			select {
			case c.events <- PunchPacketEvent{AttemptID: attemptID, From: from, PacketInfo: info, Type: packetType}:
			default:
			}
		}
		return true
	}
	return false
}

func (c *PunchPacketConn) AddAttempt(id string, metadata PunchMetadata) {
	c.access.Lock()
	defer c.access.Unlock()
	c.attempts[id] = metadata
}

func (c *PunchPacketConn) RemoveAttempt(id string) {
	c.access.Lock()
	defer c.access.Unlock()
	delete(c.attempts, id)
}

func (c *PunchPacketConn) Events() <-chan PunchPacketEvent {
	return c.events
}

func (c *PunchPacketConn) STUNEvents() <-chan STUNPacketEvent {
	return c.stunEvents
}

//go:build linux && (amd64 || arm64)

// Package netbatch is the Linux UDP packet I/O layer of the pure-Go port.
// A Batch is owned by one event loop, not safe for concurrent calls.
package netbatch

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	BatchSize  = 64 // Linux GSO segment limit, not a transport window.
	maxPayload = 65507
	udpSegment = 103
	udpGRO     = 104
)

// Linux mmsghdr on amd64 and arm64: msghdr plus unsigned int and ABI padding.
type message struct {
	Header syscall.Msghdr
	Length uint32
	_      uint32
}
type sockaddr [28]byte

// Packet.Data is borrowed until Send returns; on connected sockets Peer may
// be empty or match the fixed peer. Receive always reports the actual peer.
// Send and receive support unzoned IPv4/IPv6; scoped addresses require a future extension.
type Packet struct {
	Data []byte
	Peer netip.AddrPort
	ECN  uint8 // IP ECN bits: 0 Not-ECT, 1 ECT(1), 2 ECT(0), 3 CE
}
type Counters struct{ SendCalls, ReceiveCalls, SentPackets, ReceivedPackets, GSOMessages, GSOPackets, GROPackets, GSOFallbacks uint64 }
type Batch struct {
	raw syscall.RawConn
	// Bound once, not escaping closures and result boxes on every syscall.
	// RawConn.Control still pins the original caller-owned descriptor.
	txCall, rxCall     func(uintptr)
	txCount            int
	txResult, rxResult uintptr
	txErrno, rxErrno   syscall.Errno
	gso                bool
	ecn                bool
	connectedV4        bool
	connectedPeer      netip.AddrPort
	tos4, tos6         uint8
	stats              Counters
	tx                 [BatchSize]message
	txiov              [BatchSize]syscall.Iovec
	txaddr             [BatchSize]sockaddr
	txctrl             [BatchSize][48]byte
	ends               [BatchSize]int
	rx                 [BatchSize]message
	rxiov              [BatchSize]syscall.Iovec
	rxaddr             [BatchSize]sockaddr
	rxctrl             [BatchSize][64]byte
	rxbuf              []byte
}

// New preserves the caller's socket (including bind, mark and Android protection).
// It does not own or close the socket. GRO is optional and its result is explicit.
func New(c *net.UDPConn, gso, gro bool) (*Batch, bool, error) {
	raw, e := c.SyscallConn()
	if e != nil {
		return nil, false, e
	}
	b := &Batch{raw: raw, gso: gso, rxbuf: make([]byte, BatchSize*65536)}
	if remote := c.RemoteAddr(); remote != nil {
		a, ok := remote.(*net.UDPAddr)
		if !ok {
			return nil, false, errors.New("invalid connected UDP peer")
		}
		peer := a.AddrPort()
		if !peer.IsValid() || peer.Port() == 0 || peer.Addr().Zone() != "" {
			return nil, false, errors.New("invalid connected UDP peer")
		}
		b.connectedPeer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	}
	b.txCall, b.rxCall = b.sendControl, b.receiveControl
	enabled := false
	if gro {
		e = raw.Control(func(fd uintptr) { enabled = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_UDP, udpGRO, 1) == nil })
		if e != nil {
			return nil, false, e
		}
	}
	return b, enabled, nil
}
func (b *Batch) Stats() Counters { return b.stats }

// ConnectedPeer is immutable after New. The socket must not be reconnected.
func (b *Batch) ConnectedPeer() netip.AddrPort { return b.connectedPeer }
func encode(a netip.AddrPort, dst *sockaddr) (uint32, error) {
	*dst = sockaddr{}
	if !a.IsValid() {
		return 0, nil
	}
	ip := a.Addr()
	if ip.Zone() != "" {
		return 0, errors.New("scoped IPv6 peer unsupported")
	}
	binary.BigEndian.PutUint16(dst[2:4], a.Port())
	if ip.Is4() {
		binary.NativeEndian.PutUint16(dst[:2], syscall.AF_INET)
		v := ip.As4()
		copy(dst[4:8], v[:])
		return 16, nil
	}
	binary.NativeEndian.PutUint16(dst[:2], syscall.AF_INET6)
	v := ip.As16()
	copy(dst[8:24], v[:])
	return 28, nil
}
func decode(a *sockaddr, n uint32) (netip.AddrPort, error) {
	if n == 0 {
		return netip.AddrPort{}, nil
	}
	port := binary.BigEndian.Uint16(a[2:4])
	switch binary.NativeEndian.Uint16(a[:2]) {
	case syscall.AF_INET:
		if n < 16 {
			break
		}
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(a[4:8])), port), nil
	case syscall.AF_INET6:
		if n < 28 {
			break
		}
		if binary.NativeEndian.Uint32(a[24:28]) != 0 {
			return netip.AddrPort{}, errors.New("scoped IPv6 peer unsupported")
		}
		return netip.AddrPortFrom(netip.AddrFrom16([16]byte(a[8:24])).Unmap(), port), nil
	}
	return netip.AddrPort{}, errors.New("invalid sockaddr")
}
func (b *Batch) plan(p []Packet) (int, error) {
	m := 0
	for i := 0; i < len(p); {
		start := i
		size := len(p[i].Data)
		if size == 0 || size > maxPayload {
			return 0, errors.New("invalid UDP payload length")
		}
		i++
		if b.gso {
			for i < len(p) && i-start < BatchSize && len(p[i].Data) == size && p[i].Peer == p[start].Peer && p[i].ECN == p[start].ECN && (i-start+1)*size <= maxPayload {
				i++
			}
		}
		for j := start; j < i; j++ {
			b.txiov[j] = syscall.Iovec{Base: &p[j].Data[0], Len: uint64(len(p[j].Data))}
		}
		peer := p[start].Peer
		if b.connectedPeer.IsValid() {
			if peer.IsValid() && peer != b.connectedPeer {
				return 0, errors.New("UDP destination differs from connected peer")
			}
			// No msg_name override on a connected/protected socket.
			peer = netip.AddrPort{}
		}
		n, e := encode(peer, &b.txaddr[m])
		if e != nil {
			return 0, e
		}
		h := syscall.Msghdr{Iov: &b.txiov[start], Iovlen: uint64(i - start)}
		if n != 0 {
			h.Name = &b.txaddr[m][0]
			h.Namelen = n
		}
		c := &b.txctrl[m]
		var used int
		if i-start > 1 {
			used = appendControl(c[:], 0, syscall.IPPROTO_UDP, udpSegment, 2, uint32(size))
		}
		if p[start].ECN > 3 || (!b.ecn && p[start].ECN != 0) {
			return 0, errors.New("invalid UDP ECN marking")
		}
		if b.ecn {
			v4 := b.connectedV4
			if p[start].Peer.IsValid() {
				v4 = p[start].Peer.Addr().Is4()
			}
			level, typ, tos := syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS, b.tos6
			if v4 {
				level, typ, tos = syscall.IPPROTO_IP, syscall.IP_TOS, b.tos4
			}
			if tos&3 != p[start].ECN {
				used = appendControl(c[:], used, level, typ, 4, uint32(tos&0xfc|p[start].ECN))
			}
		}
		if used != 0 {
			h.Control = &c[0]
			h.Controllen = uint64(used)
		}
		b.tx[m] = message{Header: h}
		b.ends[m] = i
		m++
	}
	return m, nil
}

// Only the Batch owner invokes these prebound callbacks. No fd survives
// RawConn.Control, and the syscall retains the same nonblocking flags.
func (b *Batch) sendControl(fd uintptr) {
	for {
		b.stats.SendCalls++
		b.txResult, _, b.txErrno = syscall.Syscall6(sysSendMmsg, fd, uintptr(unsafe.Pointer(&b.tx[0])), uintptr(b.txCount), syscall.MSG_DONTWAIT, 0, 0)
		if b.txErrno != syscall.EINTR {
			return
		}
	}
}
func (b *Batch) receiveControl(fd uintptr) {
	for {
		b.stats.ReceiveCalls++
		b.rxResult, _, b.rxErrno = syscall.Syscall6(syscall.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&b.rx[0])), BatchSize, syscall.MSG_DONTWAIT, 0, 0)
		if b.rxErrno != syscall.EINTR {
			return
		}
	}
}

// TrySend sends up to BatchSize packets; n is the exact accepted prefix.
// EAGAIN/partial send leaves the unsent suffix with the caller. No padding,
// no payload copy, no waiting for more packets and no hidden packet queue.
func (b *Batch) TrySend(p []Packet) (n int, err error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(p) > BatchSize {
		p = p[:BatchSize]
	}
	defer func() { clear(b.tx[:]); clear(b.txiov[:]); runtime.KeepAlive(p) }()
	for {
		m, e := b.plan(p)
		if e != nil {
			return 0, e
		}
		b.txCount = m
		e = b.raw.Control(b.txCall)
		if e != nil {
			return 0, e
		}
		sent, errno := b.txResult, b.txErrno
		if errno != 0 {
			if b.gso && (errno == syscall.EINVAL || errno == syscall.EIO || errno == syscall.ENOPROTOOPT || errno == syscall.EOPNOTSUPP) {
				b.gso = false
				b.stats.GSOFallbacks++
				continue
			}
			return 0, errno
		}
		if sent == 0 {
			return 0, nil
		}
		n = b.ends[sent-1]
		prev := 0
		for i := 0; i < int(sent); i++ {
			count := b.ends[i] - prev
			if count > 1 {
				b.stats.GSOMessages++
				b.stats.GSOPackets += uint64(count)
			}
			prev = b.ends[i]
		}
		b.stats.SentPackets += uint64(n)
		return n, nil
	}
}

// TryReceive drains one batch without blocking. Packet data is a borrowed view,
// valid only during consume. GRO splitting is a slice operation, not a copy.
func (b *Batch) TryReceive(consume func(Packet)) (int, error) {
	for i := range b.rx {
		b.rxiov[i] = syscall.Iovec{Base: &b.rxbuf[i*65536], Len: 65536}
		b.rx[i] = message{Header: syscall.Msghdr{Name: &b.rxaddr[i][0], Namelen: 28, Iov: &b.rxiov[i], Iovlen: 1, Control: &b.rxctrl[i][0], Controllen: 64}}
	}
	e := b.raw.Control(b.rxCall)
	if e != nil {
		return 0, e
	}
	got, errno := b.rxResult, b.rxErrno
	if errno != 0 {
		return 0, errno
	}
	runtime.KeepAlive(b)
	total := 0
	for i := 0; i < int(got); i++ {
		h := &b.rx[i].Header
		n := int(b.rx[i].Length)
		if h.Flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 || n > 65536 {
			return total, errors.New("truncated UDP packet")
		}
		if n == 0 {
			continue
		}
		peer, e := decode(&b.rxaddr[i], h.Namelen)
		if e != nil {
			return total, e
		}
		if b.connectedPeer.IsValid() {
			if peer.IsValid() && peer != b.connectedPeer {
				return total, errors.New("UDP source differs from connected peer")
			}
			peer = b.connectedPeer
		}
		seg := n
		var ecn uint8
		// Parse the small control buffer directly; no per-packet slice allocation.
		ctrl := b.rxctrl[i][:int(h.Controllen)]
		for len(ctrl) >= syscall.CmsgLen(0) {
			ch := (*syscall.Cmsghdr)(unsafe.Pointer(&ctrl[0]))
			l := int(ch.Len)
			if l < syscall.CmsgLen(0) || l > len(ctrl) {
				return total, errors.New("invalid UDP control")
			}
			if ch.Level == syscall.IPPROTO_UDP && ch.Type == udpGRO {
				if l < syscall.CmsgLen(4) {
					return total, errors.New("short GRO control")
				}
				seg = int(binary.NativeEndian.Uint32(ctrl[syscall.CmsgLen(0):]))
				if seg <= 0 || seg > n {
					return total, errors.New("invalid GRO size")
				}
			}
			if ch.Level == syscall.IPPROTO_IP && ch.Type == syscall.IP_TOS && l >= syscall.CmsgLen(1) {
				ecn = ctrl[syscall.CmsgLen(0)] & 3
			}
			if ch.Level == syscall.IPPROTO_IPV6 && ch.Type == syscall.IPV6_TCLASS && l >= syscall.CmsgLen(4) {
				ecn = uint8(binary.NativeEndian.Uint32(ctrl[syscall.CmsgLen(0):])) & 3
			}
			step := syscall.CmsgSpace(l - syscall.CmsgLen(0))
			if step > len(ctrl) {
				break
			}
			ctrl = ctrl[step:]
		}
		data := b.rxbuf[i*65536 : i*65536+n]
		for off := 0; off < n; off += seg {
			end := off + seg
			if end > n {
				end = n
			}
			consume(Packet{Data: data[off:end:end], Peer: peer, ECN: ecn})
			total++
			b.stats.ReceivedPackets++
			if seg < n {
				b.stats.GROPackets++
			}
		}
	}
	return total, nil
}

// EnablePMTU prevents IP fragmentation and lets authenticated QUIC probes
// discover the packetization limit instead of trusting an ICMP size claim.
// This changes only the caller-owned UDP socket supplied to Batch.
func (b *Batch) EnablePMTU() error {
	var err error
	e := b.raw.Control(func(fd uintptr) {
		f := int(fd)
		domain, x := syscall.GetsockoptInt(f, syscall.SOL_SOCKET, syscall.SO_DOMAIN)
		if x != nil {
			err = x
			return
		}
		if domain == syscall.AF_INET6 {
			err = syscall.SetsockoptInt(f, syscall.IPPROTO_IPV6, syscall.IPV6_MTU_DISCOVER, syscall.IP_PMTUDISC_PROBE)
			if err != nil {
				return
			}
			v6only, x := syscall.GetsockoptInt(f, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY)
			if x != nil {
				err = x
				return
			}
			if v6only != 0 {
				return
			}
		} else if domain != syscall.AF_INET {
			err = syscall.EAFNOSUPPORT
			return
		}
		err = syscall.SetsockoptInt(f, syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER, syscall.IP_PMTUDISC_PROBE)
	})
	if e != nil {
		return e
	}
	return err
}

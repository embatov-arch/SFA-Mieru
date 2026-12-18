//go:build linux && cgo && with_zeptun && with_zeptun_native

package zeptun

/*
#include "provider.h"
*/
import "C"

import (
    "errors"
    "net/netip"
    "runtime/cgo"
    "sync"
    "unsafe"
)

// Verdict must be an explicit routing result; unknown values are rejected.
type Verdict uint32
const (
    Proxy Verdict = iota
    Direct
    Drop
    Reject
)

const (
    StreamReadable uint32 = 1
    StreamWritable uint32 = 2
    StreamFailed uint32 = 4
    StreamWouldBlock = -1
    StreamError = -2
)

// Flow is the original five tuple before any DNS or route transformation.
type Flow struct {
    Protocol uint8
    Source, Destination netip.AddrPort
}

// Token is unique within one engine and worker, separately per protocol.
type Token struct {
    Worker uint16
    ID uint64
}

type StreamEvent struct {
    Flow Flow
    Token Token
    Flags uint32
}
type Datagram struct {
    Flow Flow
    Token Token
    Size int
    SegmentSize uint16
}

// TransportProvider is the only proxy data-plane consumer. Implementations
// must be nonblocking and must not retain borrowed slices after return.
// TCP read/write returns bytes, -1=would block, -2=error; read 0=EOF.
// Shutdown returns 1=FIN queued, 0=would block, -1=error.
// UDP Receive writes into the supplied Zeptun buffer. Send receives an entire
// original GSO group, not a series of per-packet callbacks. The provider owns
// protocol framing, selected outbound, and transport-level backpressure.
// An unsupported or unclassified route must return Reject/Drop, never Direct.
type TransportProvider interface {
    OpenStream(Token, Flow) Verdict
    ReadStream(Token, []byte) int
    WriteStream(Token, [][]byte) int
    ShutdownStream(Token) int
    CloseStream(Token)
    PollStream(uint16) (StreamEvent, bool)
    OpenUDP(Token, Flow, []byte, uint16) Verdict
    SendUDP(Token, []byte, uint16) bool
    ReceiveUDP(uint16, []byte) (Datagram, bool)
    CloseUDP(Token)
}

// SocketProtector is required for VPN-service file-descriptor mode.
type SocketProtector interface { ProtectSocket(fd int) bool }

type ProviderEngine struct {
    *NativeEngine
    mu sync.Mutex
    allocation *C.MirzaZeptunProvider
    handle cgo.Handle
}

// StartProvider binds a real transport provider to Zeptun. This is not a
// router by itself. The provider must implement the full policy, including
// DNS, or fail closed. No stock UDP listener, SOCKS or socketpair is created.
func StartProvider(config []byte, provider TransportProvider) (*ProviderEngine, error) {
    if provider == nil { return nil, errors.New("zeptun: missing transport provider") }
    handle := cgo.NewHandle(provider)
    _, protect := provider.(SocketProtector)
    allocation := C.mirza_provider_new(C.uintptr_t(handle), C.bool(protect))
    if allocation == nil {
        handle.Delete()
        return nil, errors.New("zeptun: provider context allocation failed")
    }
    engine, err := StartNative(config, unsafe.Pointer(&allocation.bindings))
    if err != nil {
        C.free(unsafe.Pointer(allocation))
        handle.Delete()
        return nil, err
    }
    return &ProviderEngine{NativeEngine: engine, allocation: allocation, handle: handle}, nil
}

// Close requires notification producers to have stopped. The C context must
// remain valid until all workers have joined, including close callbacks.
func (e *ProviderEngine) Close() error {
    e.mu.Lock()
    defer e.mu.Unlock()
    if e.allocation == nil { return nil }
    err := e.NativeEngine.Close()
    C.free(unsafe.Pointer(e.allocation))
    e.allocation = nil
    e.handle.Delete()
    return err
}

func providerOf(h C.uintptr_t) TransportProvider {
    return cgo.Handle(h).Value().(TransportProvider)
}
func makeToken(w C.uint16_t, t C.uint64_t) Token { return Token{uint16(w), uint64(t)} }
func boundedVerdict(v Verdict) C.uint32_t {
    if v > Reject { return C.uint32_t(Reject) }
    return C.uint32_t(v)
}
func fromCFlow(f *C.ZeptunFlow, proto uint8) (Flow, bool) {
    if f == nil || uint8(f.protocol) != proto { return Flow{}, false }
    var a, b netip.Addr
    switch f.family {
    case 4:
        var x, y [4]byte
        for i := range x { x[i], y[i] = byte(f.source[i]), byte(f.destination[i]) }
        a, b = netip.AddrFrom4(x), netip.AddrFrom4(y)
    case 6:
        var x, y [16]byte
        for i := range x { x[i], y[i] = byte(f.source[i]), byte(f.destination[i]) }
        a, b = netip.AddrFrom16(x), netip.AddrFrom16(y)
    default: return Flow{}, false
    }
    return Flow{proto, netip.AddrPortFrom(a, uint16(f.source_port)), netip.AddrPortFrom(b, uint16(f.destination_port))}, true
}
func intoCFlow(out *C.ZeptunFlow, f Flow, proto uint8) bool {
    a, b := f.Source.Addr(), f.Destination.Addr()
    if out == nil || f.Protocol != proto || !a.IsValid() || !b.IsValid() || a.BitLen() != b.BitLen() { return false }
    *out = C.ZeptunFlow{}
    out.protocol = C.uint8_t(proto)
    out.source_port, out.destination_port = C.uint16_t(f.Source.Port()), C.uint16_t(f.Destination.Port())
    if a.Is4() {
        out.family = 4
        x, y := a.As4(), b.As4()
        for i := range x { out.source[i], out.destination[i] = C.uint8_t(x[i]), C.uint8_t(y[i]) }
    } else {
        out.family = 6
        x, y := a.As16(), b.As16()
        for i := range x { out.source[i], out.destination[i] = C.uint8_t(x[i]), C.uint8_t(y[i]) }
    }
    return true
}
func borrowed(p *C.uint8_t, n C.size_t) ([]byte, bool) {
    // One TUN pool element cannot exceed the signed C result width.
    if uint64(n) > 1<<31-1 || (p == nil && n != 0) { return nil, false }
    return unsafe.Slice((*byte)(unsafe.Pointer(p)), int(n)), true
}
func streamResult(n, max int) C.int {
    if n < StreamError || n > max { return C.int(StreamError) }
    return C.int(n)
}
func validSegment(n int, seg uint16) bool { return n <= 65535 && int(seg) <= n }

//export mirza_go_stream_open
func mirza_go_stream_open(h C.uintptr_t, w C.uint16_t, t C.uint64_t, f *C.ZeptunFlow) C.uint32_t {
    flow, ok := fromCFlow(f, 6)
    if !ok || t == 0 { return C.uint32_t(Reject) }
    return boundedVerdict(providerOf(h).OpenStream(makeToken(w,t), flow))
}

//export mirza_go_stream_read
func mirza_go_stream_read(h C.uintptr_t, w C.uint16_t, t C.uint64_t, p *C.uint8_t, n C.size_t) C.int {
    dst, ok := borrowed(p,n)
    if !ok { return C.int(StreamError) }
    return streamResult(providerOf(h).ReadStream(makeToken(w,t),dst),len(dst))
}

//export mirza_go_stream_write
func mirza_go_stream_write(h C.uintptr_t, w C.uint16_t, t C.uint64_t, v *C.ZeptunNativeIOVec, n C.size_t) C.int {
    // The Zig caller uses a small bounded IOV array. Avoid heap allocation
    // for the descriptors in the normal case.
    if n > 1024 || (v == nil && n != 0) { return C.int(StreamError) }
    var local [32][]byte
    var parts [][]byte
    if int(n) <= len(local) { parts = local[:int(n)] } else { parts = make([][]byte,int(n)) }
    total := 0
    for i, part := range unsafe.Slice(v,int(n)) {
        b, ok := borrowed(part.base,part.len)
        if !ok || len(b) > (1<<31-1)-total { return C.int(StreamError) }
        parts[i] = b
        total += len(b)
    }
    return streamResult(providerOf(h).WriteStream(makeToken(w,t),parts),total)
}

//export mirza_go_stream_shutdown
func mirza_go_stream_shutdown(h C.uintptr_t, w C.uint16_t, t C.uint64_t) C.int {
    n := providerOf(h).ShutdownStream(makeToken(w,t))
    if n < 0 || n > 1 { return -1 }
    return C.int(n)
}

//export mirza_go_stream_close
func mirza_go_stream_close(h C.uintptr_t,w C.uint16_t,t C.uint64_t) { providerOf(h).CloseStream(makeToken(w,t)) }

//export mirza_go_stream_poll
func mirza_go_stream_poll(h C.uintptr_t,w C.uint16_t,out *C.ZeptunNativeStreamEvent) C.int {
    e, ok := providerOf(h).PollStream(uint16(w))
    if !ok { return 0 }
    if out == nil || e.Token.Worker != uint16(w) || e.Token.ID == 0 || !intoCFlow(&out.flow,e.Flow,6) { return 0 }
    out.token, out.flags = C.uint64_t(e.Token.ID), C.uint32_t(e.Flags & (StreamReadable|StreamWritable|StreamFailed))
    return 1
}

//export mirza_go_udp_open
func mirza_go_udp_open(h C.uintptr_t,w C.uint16_t,t C.uint64_t,f *C.ZeptunFlow,p *C.uint8_t,n C.size_t,s C.uint16_t) C.uint32_t {
    flow, ok := fromCFlow(f,17)
    b, valid := borrowed(p,n)
    if !ok || !valid || t == 0 || !validSegment(len(b),uint16(s)) { return C.uint32_t(Reject) }
    return boundedVerdict(providerOf(h).OpenUDP(makeToken(w,t),flow,b,uint16(s)))
}

//export mirza_go_udp_send
func mirza_go_udp_send(h C.uintptr_t,w C.uint16_t,t C.uint64_t,p *C.uint8_t,n C.size_t,s C.uint16_t) C.bool {
    b, ok := borrowed(p,n)
    return C.bool(ok && validSegment(len(b),uint16(s)) && providerOf(h).SendUDP(makeToken(w,t),b,uint16(s)))
}

//export mirza_go_udp_recv
func mirza_go_udp_recv(h C.uintptr_t,w C.uint16_t,p *C.uint8_t,n C.size_t,out *C.ZeptunNativeUDPRx) C.int {
    b, ok := borrowed(p,n)
    if !ok || out == nil { return 0 }
    d, ok := providerOf(h).ReceiveUDP(uint16(w),b)
    if !ok || d.Token.Worker != uint16(w) || d.Token.ID == 0 || d.Size < 0 || d.Size > len(b) || !validSegment(d.Size,d.SegmentSize) || !intoCFlow(&out.flow,d.Flow,17) { return 0 }
    out.token, out.len, out.segment_size = C.uint64_t(d.Token.ID), C.size_t(d.Size), C.uint16_t(d.SegmentSize)
    return 1
}

//export mirza_go_udp_close
func mirza_go_udp_close(h C.uintptr_t,w C.uint16_t,t C.uint64_t) { providerOf(h).CloseUDP(makeToken(w,t)) }

//export mirza_go_protect
func mirza_go_protect(h C.uintptr_t,fd C.int) C.bool {
    protector, ok := providerOf(h).(SocketProtector)
    return C.bool(ok && protector.ProtectSocket(int(fd)))
}

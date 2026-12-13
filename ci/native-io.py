#!/usr/bin/env python3
"""Remove a duplicate physical send partition and transfer split TUN buffers.
Applied after controller-groups.py in the experimental native UDP overlay.
No new pacing policy, packet queue, goroutine or payload storage.
"""
import pathlib, re, subprocess as sp
ROOT=pathlib.Path(__file__).resolve().parent.parent
CORE=ROOT/'modules/mirzaquic-purego'
T=CORE/'transport'; B=CORE/'netbatch'; U=ROOT/'trace-deps/sing-tun'
files={}
def get(p): return files.get(p,p.read_text())
def edit(p,a,b,n=1):
 s=get(p);assert s.count(a)==n,(str(p),a,s.count(a),n);files[p]=s.replace(a,b)
def regex(p,a,b,n=1):
 s,k=re.subn(a,b,get(p),flags=re.M);assert k==n,(str(p),a,k,n);files[p]=s
def new(p,s):
 assert not p.exists(),p;files[p]=s

# Linux permits multiple GSO messages per sendmmsg. BatchSize is a segment
# bound per GSO message, not a bound on a logical send or its iovec table.
p=B/'batch_linux.go'
for name,typ in [('tx','message'),('txiov','syscall.Iovec'),('txaddr','sockaddr'),('txctrl','[48]byte'),('ends','int')]:
 regex(p,r'^\s*'+name+r'\s+\[BatchSize\]'+re.escape(typ)+r'$', '\n\t'+name+' []'+typ)
edit(p,'func (b *Batch) plan(p []Packet) (int, error) {\n\tm := 0\n\tfor i := 0; i < len(p); {','func (b *Batch) plan(p []Packet) (int, error) {\n\tm := 0\n\tfor i := 0; i < len(p) && m < len(b.tx); {')
s=get(p);a=s.index('// TrySend sends up to BatchSize packets;');b=s.index('// TryReceive drains one batch without blocking.',a)
files[p]=s[:a]+r'''// Linux UIO_MAXIOV bounds the mmsghdr vector, not the number of UDP
// datagrams in the logical grant. Each message may contain several GSO
// segments. Storage grows only for descriptor demand; no payload is copied.
const maxSendMessages = 1024

func resizeTX[T any](s []T, n int) []T {
    if cap(s) < n { return make([]T, n, max(n,2*cap(s))) }
    return s[:n]
}
func (b *Batch) ensureTX(n int) {
    m := min(n, maxSendMessages)
    b.tx = resizeTX(b.tx, m)
    b.txaddr = resizeTX(b.txaddr, m)
    b.txctrl = resizeTX(b.txctrl, m)
    b.ends = resizeTX(b.ends, m)
    b.txiov = resizeTX(b.txiov, n)
}

// TrySend preserves the historical physical-workspace API for other users.
func (b *Batch) TrySend(p []Packet) (int, error) {
    if len(p) > BatchSize { p = p[:BatchSize] }
    n, _, err := b.trySendPrefix(p)
    return n, err
}

// TrySendLogical accepts the native owner's entire authorized logical grant.
// A syscall may contain multiple GSO messages. Split only if the real kernel
// message-vector bound is reached; never wait, pace or replay within this API.
func (b *Batch) TrySendLogical(p []Packet) (int, error) {
    total := 0
    for total < len(p) {
        n, planned, err := b.trySendPrefix(p[total:])
        total += n
        if err != nil || n == 0 || n < planned { return total, err }
    }
    return total, nil
}

// Return accepted UDP datagrams and the planned prefix separately, so a
// short syscall is not mistaken for a full physical vector.
func (b *Batch) trySendPrefix(p []Packet) (n, planned int, err error) {
    if len(p) == 0 { return 0, 0, nil }
    b.ensureTX(len(p))
    defer func() { clear(b.tx); clear(b.txiov); runtime.KeepAlive(p) }()
    for {
        m, e := b.plan(p)
        if e != nil { return 0, 0, e }
        if m == 0 { return 0, 0, nil }
        planned = b.ends[m-1]
        b.txCount = m
        e = b.raw.Control(b.txCall)
        if e != nil { return 0, planned, e }
        sent, errno := b.txResult, b.txErrno
        if errno != 0 {
            if b.gso && (errno == syscall.EINVAL || errno == syscall.EIO || errno == syscall.ENOPROTOOPT || errno == syscall.EOPNOTSUPP) {
                b.gso = false
                b.stats.GSOFallbacks++
                continue
            }
            return 0, planned, errno
        }
        if sent > uintptr(m) { return 0, planned, errors.New("invalid sendmmsg accepted count") }
        if sent == 0 { return 0, planned, nil }
        n = b.ends[sent-1]
        prev := 0
        for i := 0; i < int(sent); i++ {
            count := b.ends[i] - prev
            if count > 1 { b.stats.GSOMessages++; b.stats.GSOPackets += uint64(count) }
            prev = b.ends[i]
        }
        b.stats.SentPackets += uint64(n)
        return n, planned, nil
    }
}

'''+s[b:]

# Engine still validates the grant and commits the exact accepted prefix.
# Only the redundant 64-datagram partition is removed for native sockets.
p=T/'engine_linux.go'
edit(p,'func (e *Engine) sendPhysicalPrefix(p []netbatch.Packet) (int, error) {','''func (e *Engine) sendPhysicalPrefix(p []netbatch.Packet) (int, error) {
    if congestion.ControllerGroups {
        if native,ok:=e.io.(*netbatch.Batch);ok{return native.TrySendLogical(p)}
    }''')

# The split GSO frame already owns an MTU-sized pooled buffer on non-arena
# platforms. Once it has passed the normal route, checksum and NAT checks,
# transfer that same buffer instead of copying its UDP payload again. Arena
# slots remain borrowed, and headroom-incompatible packets keep safe fallback.
p=U/'stack_go_engine.go'
regex(p,r'^\s*gsoFrame\s+goFrame$', '\n\tgsoFrame goFrame\n\tmqGSOSlot int')
p=U/'stack_go_udp.go'
edit(p,'e.gsoFrame = goFrame{buffer: buffer, meta: ForwardFrameMeta{dataValid: meta.needsChecksum || meta.dataValid}}\n\t\te.processFrame(&e.gsoFrame)','''e.gsoFrame = goFrame{buffer: buffer, meta: ForwardFrameMeta{dataValid: meta.needsChecksum || meta.dataValid}}
        e.mqGSOSlot = index
        e.processFrame(&e.gsoFrame)
        e.gsoFrame = goFrame{}''')
edit(p,'buffer := readWaitOptions.NewBufferSize(len(payload))\n\tbuffer.Write(payload)\n\treadWaitOptions.PostReturn(buffer)\n\te.queueNatPacket(conn, buffer, destination)','''buffer := e.mqTakeSplitPayload(packetBuffer, parsed, payload, readWaitOptions)
    if buffer==nil {
        buffer = readWaitOptions.NewBufferSize(len(payload))
        buffer.Write(payload)
        readWaitOptions.PostReturn(buffer)
    }
    e.queueNatPacket(conn, buffer, destination)''')
files[p]=get(p)+r'''

// Called only after route/NAT checks in demuxUDP. A split GSO frame's slot
// is engine-local; detaching it before publication ensures a later read,
// sleep or release cannot overwrite/free a buffer now owned by the writer.
func (e *goEngine) mqTakeSplitPayload(b *buf.Buffer, parsed *forwardPacket, payload []byte, options N.ReadWaitOptions) *buf.Buffer {
    if !N.MQControllerGroups() || b != e.gsoFrame.buffer || goArenaEnabled() || parsed.fragment { return nil }
    index := e.mqGSOSlot
    if index < 0 || index >= len(e.gsoSlots.buffers) || e.gsoSlots.buffers[index] != b { return nil }
    offset := header.IPv6MinimumSize + header.UDPMinimumSize
    if parsed.ipVersion == 4 { offset = int(header.IPv4(parsed.network).HeaderLength()) + header.UDPMinimumSize }
    packet := b.Bytes()
    if offset < 0 || offset > len(packet) || len(payload) > len(packet)-offset { return nil }
    if len(payload) > 0 && &payload[0] != &packet[offset] { return nil }
    if b.Start()+offset < options.FrontHeadroom || b.Cap()-(b.Start()+offset+len(payload)) < options.RearHeadroom { return nil }
    e.gsoSlots.buffers[index] = nil
    b.Advance(offset)
    b.Truncate(len(payload))
    // processUDPSegments already restored rear headroom with PostReturn.
    return b
}
'''

# Narrow regression tests: one actual native socket write with more than 64
# packets, multiple GSO messages in one plan, real kernel vector boundary.
new(B/'logical_io_test.go',r'''//go:build linux && (amd64 || arm64)
package netbatch
import (
    "encoding/binary"
    "net"
    "testing"
    "time"
)
func TestNativeLogicalGSOPlan(t *testing.T){
    b:=&Batch{gso:true}
    p:=make([]Packet,150)
    payload:=make([]byte,1100)
    for i:=range p{p[i].Data=payload}
    b.ensureTX(len(p))
    m,e:=b.plan(p)
    if e!=nil||m!=3||b.ends[0]!=59||b.ends[1]!=118||b.ends[2]!=150{t.Fatal(m,e,b.ends[:min(m,3)])}
    b.gso=false
    p=make([]Packet,maxSendMessages+10)
    for i:=range p{p[i].Data=payload}
    b.ensureTX(len(p))
    m,e=b.plan(p)
    if e!=nil||m!=maxSendMessages||b.ends[m-1]!=maxSendMessages{t.Fatal(m,e)}
}
func TestNativeLogicalSocket(t *testing.T){
    rx,e:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)})
    if e!=nil{t.Fatal(e)};defer rx.Close()
    if e=rx.SetReadBuffer(1<<20);e!=nil{t.Fatal(e)}
    tx,e:=net.DialUDP("udp4",nil,rx.LocalAddr().(*net.UDPAddr))
    if e!=nil{t.Fatal(e)};defer tx.Close()
    b,_,e:=New(tx,false,false);if e!=nil{t.Fatal(e)}
    p:=make([]Packet,150)
    for i:=range p{p[i].Data=make([]byte,8);binary.LittleEndian.PutUint64(p[i].Data,uint64(i))}
    n,e:=b.TrySendLogical(p)
    if e!=nil||n!=len(p)||b.Stats().SentPackets!=uint64(len(p))||b.Stats().SendCalls!=1{t.Fatal(n,e,b.Stats())}
    if e=rx.SetReadDeadline(time.Now().Add(2*time.Second));e!=nil{t.Fatal(e)}
    var data [8]byte
    for i:=range p{n,e=rx.Read(data[:]);if e!=nil||n!=8||binary.LittleEndian.Uint64(data[:])!=uint64(i){t.Fatal(i,n,e)}}
}
''')
for p,s in files.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,files)])
print('MQ_NATIVE_IO_PATCH_FILES='+str(len(files)),flush=True)

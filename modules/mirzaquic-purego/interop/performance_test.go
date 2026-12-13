//go:build linux && (amd64 || arm64)

package interop

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
	"mirzaquic/purego/congestion"
	"mirzaquic/purego/handshake"
	"mirzaquic/purego/stream"
	"mirzaquic/purego/transport"
)

const perfBytes = 32 << 20
const perfPackets = 32768
const perfPayload = 1100
const perfWindow = 64 << 20
const perfDrain = 500 * time.Millisecond

type perfRX struct {
	bytes   atomic.Uint64
	packets atomic.Uint64
	last    atomic.Int64
	// Only this connection's receive owner accesses these fields.
	seen []bool
	crc  uint32
}

func (r *perfRX) stream(b []byte, origin time.Time) {
	r.crc = crc32.Update(r.crc, crc32.IEEETable, b)
	r.bytes.Add(uint64(len(b)))
	r.last.Store(int64(time.Since(origin)))
}
func (r *perfRX) datagram(b []byte, origin time.Time) {
	if len(b) != perfPayload {
		return
	}
	i := int(binary.LittleEndian.Uint32(b))
	if i < 0 || i >= len(r.seen) || r.seen[i] {
		return
	}
	r.seen[i] = true
	r.packets.Add(1)
	r.bytes.Add(uint64(len(b)))
	r.last.Store(int64(time.Since(origin)))
}

type perfCase struct {
	ctx            context.Context
	cancel         context.CancelFunc
	t              *testing.T
	engine, mode   string
	n              int
	origin         time.Time
	payload        []byte
	datagrams      [][]byte
	rx             []*perfRX
	begin          chan struct{}
	sent, finished chan struct{}
	faults         chan error
	wg             sync.WaitGroup
	shutdown       func()
	stopOnce       sync.Once
}

func newPerf(t *testing.T, engine, mode string, n int) *perfCase {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	p := &perfCase{ctx: ctx, cancel: cancel, t: t, engine: engine, mode: mode, n: n, origin: time.Now(), begin: make(chan struct{}), sent: make(chan struct{}, n), finished: make(chan struct{}, n), faults: make(chan error, 4*n+8)}
	if mode == "stream" {
		p.payload = make([]byte, perfBytes)
		for i := range p.payload {
			p.payload[i] = byte(i*31 + 17)
		}
	} else {
		// Immutable application-owned workload, prepared before measurement.
		slab := make([]byte, perfPackets*perfPayload)
		p.datagrams = make([][]byte, perfPackets)
		for i := range p.datagrams {
			b := slab[i*perfPayload : (i+1)*perfPayload : (i+1)*perfPayload]
			binary.LittleEndian.PutUint32(b, uint32(i))
			p.datagrams[i] = b
		}
	}
	for i := 0; i < n; i++ {
		r := &perfRX{}
		if mode == "datagram" {
			r.seen = make([]bool, perfPackets)
		}
		p.rx = append(p.rx, r)
	}
	return p
}
func (p *perfCase) fail(e error) {
	if e != nil && p.ctx.Err() == nil {
		select {
		case p.faults <- e:
		default:
		}
	}
}
func (p *perfCase) wait(c <-chan struct{}, label string) {
	for i := 0; i < p.n; i++ {
		select {
		case <-c:
		case e := <-p.faults:
			p.t.Fatalf("%s: %v", label, e)
		case <-p.ctx.Done():
			p.t.Fatalf("%s: %v (%d/%d)", label, p.ctx.Err(), i, p.n)
		}
	}
}
func (p *perfCase) launch(f func()) { p.wg.Add(1); go func() { defer p.wg.Done(); f() }() }
func (p *perfCase) stop() {
	p.stopOnce.Do(func() {
		p.cancel()
		if p.shutdown != nil {
			p.shutdown()
		}
		p.wg.Wait()
	})
}
func perfSocket(t *testing.T) *net.UDPConn {
	s := udp(t)
	if e := s.SetReadBuffer(4 << 20); e != nil {
		t.Fatal(e)
	}
	if e := s.SetWriteBuffer(4 << 20); e != nil {
		t.Fatal(e)
	}
	return s
}
func perfSettings(t *testing.T, tc *tls.Config) transport.EstablishSettings {
	c := settings(t, tc)
	c.Congestion.Algorithm = congestion.CubicAlgorithm
	c.Timeout = 10 * time.Second
	c.TXBudget = stream.NewBudget(perfWindow)
	c.RXBudget = stream.NewBudget(perfWindow)
	for i, v := range c.Parameters {
		switch v.ID {
		case handshake.InitialMaxData, handshake.InitialMaxStreamDataUni, handshake.InitialMaxStreamDataBidiLocal, handshake.InitialMaxStreamDataBidiRemote:
			x, e := handshake.UintParameter(v.ID, perfWindow)
			if e != nil {
				t.Fatal(e)
			}
			c.Parameters[i] = x
		}
	}
	return c
}
func (p *perfCase) mirza() func() {
	t := p.t
	cc, sc := certs(t)
	ss, cs := perfSocket(t), perfSocket(t)
	now := func() time.Duration { return time.Since(p.origin) }
	accepted, connected := make(chan struct{}, p.n), make(chan struct{}, p.n)
	next := 0
	serverCfg := perfSettings(t, sc)
	// The server's existing budgets are shared by all sessions on its owner.
	serverCfg.RXBudget = stream.NewBudget(uint64(p.n) * perfWindow)
	serverCfg.TXBudget = stream.NewBudget(uint64(p.n) * perfWindow)
	sl, e := transport.NewServerLoop(ss, transport.ServerSettings{Establish: serverCfg, MaxConnections: p.n, Accepted: func(_ transport.HandshakeInfo, _ *transport.SharedSession) (transport.SessionCallbacks, transport.LoopHooks, error) {
		if next >= p.n {
			return transport.SessionCallbacks{}, transport.LoopHooks{}, fmt.Errorf("unexpected connection")
		}
		r := p.rx[next]
		next++
		accepted <- struct{}{}
		cb := transport.SessionCallbacks{Data: func(_ uint64, b []byte) { r.stream(b, p.origin) }, FIN: func(_ uint64) { p.finished <- struct{}{} }, Datagram: func(b []byte) { r.datagram(b, p.origin) }}
		return cb, transport.LoopHooks{Closed: p.fail}, nil
	}}, now)
	if e != nil {
		t.Fatal(e)
	}
	deferOnFail := true
	defer func() {
		if deferOnFail {
			p.cancel()
			sl.Close()
		}
	}()
	cl, e := transport.NewClientLoop(cs, transport.ClientSettings{MaxConnections: p.n, GSO: true, GRO: true}, now)
	if e != nil {
		t.Fatal(e)
	}
	// Register cleanup before starting either owner.
	t.Cleanup(func() { p.cancel(); cl.Close(); sl.Close(); p.wg.Wait() })
	p.launch(func() { p.fail(sl.Run(p.ctx, transport.LoopHooks{})) })
	p.launch(func() { p.fail(cl.Run(p.ctx, transport.LoopHooks{})) })
	handles := make([]*transport.SharedSession, 0, p.n)
	for i := 0; i < p.n; i++ {
		var enabled, submitted bool
		off := 0
		hooks := transport.LoopHooks{Closed: p.fail, Work: func(q *transport.Session, _ time.Duration) error {
			if !enabled {
				select {
				case <-p.begin:
					enabled = true
				default:
					return nil
				}
			}
			if p.mode != "stream" || submitted {
				return nil
			}
			id, e := q.Open(true)
			if e != nil {
				return e
			}
			// One immutable application buffer per stream, retained until ACK.
			if e = q.Write(id, p.payload, true, nil); e != nil {
				return e
			}
			submitted = true
			p.sent <- struct{}{}
			return nil
		}, Datagrams: func(q *transport.Session, now time.Duration) (bool, transport.SendResult, error) {
			if !enabled || p.mode != "datagram" || off == len(p.datagrams) {
				return false, transport.SendResult{}, nil
			}
			out, e := q.SendDatagrams(now, p.datagrams[off:min(off+64, len(p.datagrams))])
			off += out.Accepted
			if off == len(p.datagrams) {
				p.sent <- struct{}{}
			}
			return off < len(p.datagrams), out, e
		}}
		h, e := cl.Dial(ss.LocalAddr().(*net.UDPAddr).AddrPort(), perfSettings(t, cc), hooks, func(_ transport.HandshakeInfo, _ *transport.SharedSession) error { connected <- struct{}{}; return nil })
		if e != nil {
			t.Fatal(e)
		}
		handles = append(handles, h)
	}
	p.wait(connected, "Mirza client confirmation")
	p.wait(accepted, "Mirza server confirmation")
	deferOnFail = false
	return func() {
		close(p.begin)
		for _, h := range handles {
			if e := h.Wake(); e != nil {
				t.Fatal(e)
			}
		}
	}
}
func perfExternalConfig() *quic.Config {
	c := externalConfig()
	c.HandshakeIdleTimeout = 10 * time.Second
	c.MaxIdleTimeout = 45 * time.Second
	c.InitialStreamReceiveWindow = perfWindow
	c.MaxStreamReceiveWindow = perfWindow
	c.InitialConnectionReceiveWindow = perfWindow
	c.MaxConnectionReceiveWindow = perfWindow
	return c
}
func (p *perfCase) external() func() {
	t := p.t
	cc, sc := certs(t)
	cc.SessionTicketsDisabled = true
	sc.SessionTicketsDisabled = true
	ss, cs := perfSocket(t), perfSocket(t)
	st := &quic.Transport{Conn: ss, ConnectionIDLength: 12}
	ct := &quic.Transport{Conn: cs, ConnectionIDLength: 12}
	p.shutdown = func() { ct.Close(); st.Close() }
	t.Cleanup(p.stop)
	ln, e := st.Listen(sc, perfExternalConfig())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { p.cancel(); ln.Close() })
	for i := 0; i < p.n; i++ {
		c, e := ct.Dial(p.ctx, ss.LocalAddr(), cc, perfExternalConfig())
		if e != nil {
			t.Fatal(e)
		}
		s, e := ln.Accept(p.ctx)
		if e != nil {
			t.Fatal(e)
		}
		r := p.rx[i]
		p.launch(func() {
			if p.mode == "stream" {
				str, e := s.AcceptUniStream(p.ctx)
				if e != nil {
					p.fail(e)
					return
				}
				deadline, _ := p.ctx.Deadline()
				str.SetReadDeadline(deadline)
				buf := make([]byte, 64<<10)
				for {
					n, e := str.Read(buf)
					if n > 0 {
						r.stream(buf[:n], p.origin)
					}
					if e == io.EOF {
						p.finished <- struct{}{}
						return
					}
					if e != nil {
						p.fail(e)
						return
					}
				}
			}
			for {
				b, e := s.ReceiveDatagram(p.ctx)
				if e != nil {
					p.fail(e)
					return
				}
				r.datagram(b, p.origin)
			}
		})
		p.launch(func() {
			select {
			case <-p.begin:
			case <-p.ctx.Done():
				return
			}
			if p.mode == "stream" {
				str, e := c.OpenUniStreamSync(p.ctx)
				if e != nil {
					p.fail(e)
					return
				}
				deadline, _ := p.ctx.Deadline()
				str.SetWriteDeadline(deadline)
				n, e := str.Write(p.payload)
				if e != nil {
					p.fail(e)
					return
				}
				if n != len(p.payload) {
					p.fail(io.ErrShortWrite)
					return
				}
				if e = str.Close(); e != nil {
					p.fail(e)
					return
				}
			} else {
				for _, b := range p.datagrams {
					if e := c.SendDatagram(b); e != nil {
						p.fail(e)
						return
					}
				}
			}
			p.sent <- struct{}{}
		})
	}
	return func() { close(p.begin) }
}
func cpuSeconds(r syscall.Rusage) float64 {
	return float64(r.Utime.Sec+r.Stime.Sec) + float64(r.Utime.Usec+r.Stime.Usec)/1e6
}
func TestPerformance(t *testing.T) {
	if os.Getenv("MQ_PERF") != "1" {
		t.Skip("explicit performance job only")
	}
	engine, mode := os.Getenv("MQ_ENGINE"), os.Getenv("MQ_MODE")
	n, e := strconv.Atoi(os.Getenv("MQ_CONNECTIONS"))
	if e != nil || (n != 1 && n != 4) || (engine != "mirza" && engine != "quic-go") || (mode != "stream" && mode != "datagram") {
		t.Fatal("invalid performance case")
	}
	p := newPerf(t, engine, mode, n)
	defer p.stop()
	var start func()
	if engine == "mirza" {
		start = p.mirza()
	} else {
		start = p.external()
	}
	// Exclude certificate generation, sockets, payload allocation and handshakes.
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	var r0, r1 syscall.Rusage
	if e := syscall.Getrusage(syscall.RUSAGE_SELF, &r0); e != nil {
		t.Fatal(e)
	}
	ts := time.Now()
	start()
	p.wait(p.sent, "send submission")
	submitted := time.Since(ts)
	if mode == "stream" {
		p.wait(p.finished, "STREAM FIN")
	} else {
		// DATAGRAM is unreliable. Observe a fixed drain interval instead of
		// declaring send-queue acceptance to be network delivery.
		timer := time.NewTimer(perfDrain)
		defer timer.Stop()
		select {
		case <-timer.C:
		case e := <-p.faults:
			t.Fatal(e)
		case <-p.ctx.Done():
			t.Fatal(p.ctx.Err())
		}
	}
	measured := time.Since(ts)
	if e := syscall.Getrusage(syscall.RUSAGE_SELF, &r1); e != nil {
		t.Fatal(e)
	}
	runtime.ReadMemStats(&m1)
	select {
	case e := <-p.faults:
		t.Fatal(e)
	default:
	}
	// Owners are stopped before reading receiver-owned CRC / bitmap state.
	p.stop()
	var got, packets uint64
	var latest int64
	for _, r := range p.rx {
		got += r.bytes.Load()
		packets += r.packets.Load()
		latest = max(latest, r.last.Load())
	}
	expected := uint64(n) * perfBytes
	if mode == "datagram" {
		expected = uint64(n) * perfPackets * perfPayload
	}
	if mode == "stream" {
		want := crc32.ChecksumIEEE(p.payload)
		for _, r := range p.rx {
			if r.bytes.Load() != perfBytes || r.crc != want {
				t.Fatalf("STREAM integrity bytes=%d CRC=%08x want=%08x", r.bytes.Load(), r.crc, want)
			}
		}
	}
	// A late packet after the measurement boundary makes the trial invalid,
	// rather than inflating delivered goodput with bytes from outside the window.
	delivery := time.Duration(latest) - ts.Sub(p.origin)
	if got == 0 || got > expected || delivery <= 0 || delivery > measured {
		t.Fatalf("invalid receive sample bytes=%d delivery=%s window=%s", got, delivery, measured)
	}
	if mode == "datagram" && got != packets*perfPayload {
		t.Fatal("DATAGRAM accounting mismatch")
	}
	cpu := cpuSeconds(r1) - cpuSeconds(r0)
	// One JSON-like stable line per fresh process; Mbps uses decimal units.
	t.Logf("MQPERF engine=%s mode=%s procs=%d host_cpus=%d conns=%d expected_B=%d received_B=%d received_datagrams=%d missing_pct=%.4f delivery_ms=%.3f submitted_ms=%.3f measured_ms=%.3f goodput_Mbps=%.3f window_Mbps=%.3f cpu_s=%.6f cpu_pct_one_core=%.2f cpu_ms_per_MiB=%.3f alloc_B=%d mallocs=%d heap_before_B=%d heap_after_B=%d peak_rss_KiB=%d", engine, mode, runtime.GOMAXPROCS(0), runtime.NumCPU(), n, expected, got, packets, 100*float64(expected-got)/float64(expected), float64(delivery)/1e6, float64(submitted)/1e6, float64(measured)/1e6, float64(got)*8/delivery.Seconds()/1e6, float64(got)*8/measured.Seconds()/1e6, cpu, 100*cpu/measured.Seconds(), 1000*cpu/(float64(got)/(1<<20)), m1.TotalAlloc-m0.TotalAlloc, m1.Mallocs-m0.Mallocs, m0.HeapAlloc, m1.HeapAlloc, r1.Maxrss)
}

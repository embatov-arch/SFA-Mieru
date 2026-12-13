//go:build linux && (amd64 || arm64)

package interop

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
	"mirzaquic/purego/transport"
)

const rateDuration = 5 * time.Second
const rateDrain = 500 * time.Millisecond
const rateTick = time.Millisecond
const rateBurst = 2 * time.Millisecond

// A virtual source, independent of the transport's congestion controller.
// Scheduled sequence numbers are never replayed to catch up a missed slot.
// At most 2 ms of offered traffic may be pending. Buffers are reused only
// after synchronous Mirza packetization / quic-go's copying SendDatagram.
type rateCursor struct {
	rate, total, next, submitted, late int
}

func (c *rateCursor) due(elapsed time.Duration) int {
	elapsed = max(0, min(rateDuration, elapsed))
	return min(c.total, int(int64(elapsed)*int64(c.rate)/(int64(perfPayload)*8000)))
}
func (c *rateCursor) plan(elapsed time.Duration) int {
	if elapsed >= rateDuration {
		return 0
	}
	due := c.due(elapsed)
	c.next = max(c.next, c.due(elapsed-rateBurst))
	return min(64, max(0, due-c.next))
}
func (c *rateCursor) accept(n int, elapsed time.Duration) {
	c.next += n
	c.submitted += n
	if elapsed >= rateDuration {
		c.late += n
	}
}
func newRateCursor(rate int) rateCursor {
	return rateCursor{rate: rate, total: int(int64(rateDuration) * int64(rate) / (int64(perfPayload) * 8000))}
}

func TestRateCursor(t *testing.T) {
	c := newRateCursor(1000)
	if c.total != 568181 || c.due(time.Millisecond) != 113 {
		t.Fatalf("rate arithmetic: %+v due=%d", c, c.due(time.Millisecond))
	}
	if n := c.plan(time.Millisecond); n != 64 {
		t.Fatalf("batch %d", n)
	}
	c.accept(32, time.Millisecond)
	if n := c.plan(time.Millisecond); n != 64 || c.next != 32 {
		t.Fatalf("partial prefix %d %+v", n, c)
	}
	if n := c.plan(10 * time.Millisecond); n != 64 || c.next != 909 {
		t.Fatalf("bounded backlog %d %+v", n, c)
	}
	if c.plan(rateDuration) != 0 {
		t.Fatal("send after deadline")
	}
}

// Only the receiving owner mutates these fields. Measurement begins with a
// channel publication and ends after the receiving owner has joined.
type rateReceiver struct {
	seen                                               []bool
	received, ontime, duplicates, invalid, afterCutoff int
}

func (r *rateReceiver) receive(b []byte, elapsed time.Duration) {
	if elapsed > rateDuration+rateDrain {
		r.afterCutoff++
		return
	}
	if len(b) != perfPayload {
		r.invalid++
		return
	}
	seq := int(binary.LittleEndian.Uint32(b))
	if seq < 0 || seq >= len(r.seen) {
		r.invalid++
		return
	}
	if r.seen[seq] {
		r.duplicates++
		return
	}
	r.seen[seq] = true
	r.received++
	if elapsed <= rateDuration {
		r.ontime++
	}
}

type rateTrial struct {
	t                           *testing.T
	ctx                         context.Context
	cancel                      context.CancelFunc
	wg                          sync.WaitGroup
	stopOnce                    sync.Once
	shutdown                    func()
	mirzaLoops                  []*transport.Loop
	batchDiag, slotMode         bool
	attempts, offered, accepted uint64
	histogram                   [65]uint64
	blocks                      [6]uint64
	begin, done                 chan struct{}
	faults                      chan error
	start                       time.Time
	senderDone                  time.Duration
	cursor                      rateCursor
	rx                          rateReceiver
}

func newRateTrial(t *testing.T, rate int) *rateTrial {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	c := newRateCursor(rate)
	return &rateTrial{t: t, ctx: ctx, cancel: cancel, begin: make(chan struct{}), done: make(chan struct{}), faults: make(chan error, 8), cursor: c, rx: rateReceiver{seen: make([]bool, c.total)}}
}
func (p *rateTrial) fail(e error) {
	if e != nil && p.ctx.Err() == nil {
		select {
		case p.faults <- e:
		default:
		}
	}
}
func (p *rateTrial) launch(f func()) { p.wg.Add(1); go func() { defer p.wg.Done(); f() }() }
func (p *rateTrial) stop() {
	p.stopOnce.Do(func() {
		p.cancel()
		if p.shutdown != nil {
			p.shutdown()
		}
		p.wg.Wait()
	})
}
func (p *rateTrial) wait(c <-chan struct{}, label string) {
	p.t.Helper()
	select {
	case <-c:
	case e := <-p.faults:
		p.t.Fatalf("%s: %v", label, e)
	case <-p.ctx.Done():
		p.t.Fatalf("%s: %v", label, p.ctx.Err())
	}
}
func (p *rateTrial) receive(b []byte) {
	select {
	case <-p.begin:
		p.rx.receive(b, time.Since(p.start))
	default:
	}
}
func (p *rateTrial) finishSender() { p.senderDone = time.Since(p.start); close(p.done) }

func (p *rateTrial) mirza() {
	t := p.t
	cc, sc := certs(t)
	ss, cs := perfSocket(t), perfSocket(t)
	origin := time.Now()
	now := func() time.Duration { return time.Since(origin) }
	accepted, connected := make(chan struct{}, 1), make(chan struct{}, 1)
	sl, e := transport.NewServerLoop(ss, transport.ServerSettings{Establish: perfSettings(t, sc), MaxConnections: 1, Accepted: func(_ transport.HandshakeInfo, _ *transport.SharedSession) (transport.SessionCallbacks, transport.LoopHooks, error) {
		accepted <- struct{}{}
		return transport.SessionCallbacks{Datagram: p.receive}, transport.LoopHooks{Closed: p.fail}, nil
	}}, now)
	if e != nil {
		t.Fatal(e)
	}
	p.shutdown = func() { sl.Close() }
	cl, e := transport.NewClientLoop(cs, transport.ClientSettings{MaxConnections: 1, GSO: true, GRO: true}, now)
	if e != nil {
		t.Fatal(e)
	}
	p.shutdown = func() { cl.Close(); sl.Close() }
	p.mirzaLoops = []*transport.Loop{cl, sl}
	p.launch(func() { p.fail(sl.Run(p.ctx, transport.LoopHooks{})) })
	p.launch(func() { p.fail(cl.Run(p.ctx, transport.LoopHooks{})) })
	var slab [64][perfPayload]byte
	var batch [64][]byte
	for i := range batch {
		batch[i] = slab[i][:]
	}
	finished := false
	hooks := transport.LoopHooks{Closed: p.fail, Datagrams: func(q *transport.Session, n time.Duration) (bool, transport.SendResult, error) {
		if finished {
			return false, transport.SendResult{}, nil
		}
		select {
		case <-p.begin:
		default:
			return false, transport.SendResult{}, nil
		}
		elapsed := time.Since(p.start)
		if elapsed >= rateDuration {
			finished = true
			p.finishSender()
			return false, transport.SendResult{}, nil
		}
		offer := elapsed
		if p.slotMode {
			// Publish new source traffic only at the existing 1 ms cadence.
			// An ACK can retry an eligible suffix, not create new traffic.
			// Expiration still uses real elapsed time (same 2 ms limit).
			p.cursor.next = max(p.cursor.next, p.cursor.due(elapsed-rateBurst))
			offer = elapsed / rateTick * rateTick
		}
		count := p.cursor.plan(offer)
		if count == 0 {
			return false, transport.SendResult{}, nil
		}
		for i := 0; i < count; i++ {
			binary.LittleEndian.PutUint32(batch[i], uint32(p.cursor.next+i))
		}
		out, e := q.SendDatagrams(n, batch[:count])
		if p.batchDiag {
			p.attempts++
			p.offered += uint64(count)
			if out.Accepted < 0 || out.Accepted > count {
				t.Errorf("invalid accepted prefix %d/%d", out.Accepted, count)
			} else {
				p.accepted += uint64(out.Accepted)
				p.histogram[out.Accepted]++
			}
			if int(out.Blocked) < len(p.blocks) {
				p.blocks[out.Blocked]++
			}
		}
		p.cursor.accept(out.Accepted, time.Since(p.start))
		// Only an eligible suffix stays pending. The next application tick wakes
		// the existing loop; no new transport timer or packet queue is installed.
		return p.cursor.next < p.cursor.due(offer), out, e
	}}
	h, e := cl.Dial(ss.LocalAddr().(*net.UDPAddr).AddrPort(), perfSettings(t, cc), hooks, func(_ transport.HandshakeInfo, _ *transport.SharedSession) error { connected <- struct{}{}; return nil })
	if e != nil {
		t.Fatal(e)
	}
	p.wait(connected, "Mirza confirmation")
	p.wait(accepted, "Mirza accept")
	p.launch(func() {
		select {
		case <-p.begin:
		case <-p.ctx.Done():
			return
		}
		ticker := time.NewTicker(rateTick)
		defer ticker.Stop()
		for {
			select {
			case <-p.done:
				return
			case <-p.ctx.Done():
				return
			case <-ticker.C:
				if e := h.Wake(); e != nil {
					p.fail(e)
					return
				}
			}
		}
	})
}

func (p *rateTrial) external() {
	t := p.t
	cc, sc := certs(t)
	cc.SessionTicketsDisabled = true
	sc.SessionTicketsDisabled = true
	ss, cs := perfSocket(t), perfSocket(t)
	st := &quic.Transport{Conn: ss, ConnectionIDLength: 12}
	ct := &quic.Transport{Conn: cs, ConnectionIDLength: 12}
	p.shutdown = func() { ct.Close(); st.Close() }
	ln, e := st.Listen(sc, perfExternalConfig())
	if e != nil {
		t.Fatal(e)
	}
	c, e := ct.Dial(p.ctx, ss.LocalAddr(), cc, perfExternalConfig())
	if e != nil {
		t.Fatal(e)
	}
	s, e := ln.Accept(p.ctx)
	if e != nil {
		t.Fatal(e)
	}
	p.launch(func() {
		for {
			b, e := s.ReceiveDatagram(p.ctx)
			if e != nil {
				p.fail(e)
				return
			}
			p.receive(b)
		}
	})
	p.launch(func() {
		select {
		case <-p.begin:
		case <-p.ctx.Done():
			return
		}
		ticker := time.NewTicker(rateTick)
		defer ticker.Stop()
		var b [perfPayload]byte
		for {
			select {
			case <-ticker.C:
			case <-p.ctx.Done():
				return
			}
			for {
				elapsed := time.Since(p.start)
				if elapsed >= rateDuration {
					p.finishSender()
					return
				}
				count := p.cursor.plan(elapsed)
				if count == 0 {
					break
				}
				for i := 0; i < count; i++ {
					if time.Since(p.start) >= rateDuration {
						p.finishSender()
						return
					}
					binary.LittleEndian.PutUint32(b[:], uint32(p.cursor.next))
					if e := c.SendDatagram(b[:]); e != nil {
						p.fail(e)
						return
					}
					p.cursor.accept(1, time.Since(p.start))
				}
			}
		}
	})
}

func TestPacedDatagram(t *testing.T) {
	if os.Getenv("MQ_PACED") != "1" {
		t.Skip("explicit fixed-rate job only")
	}
	engine := os.Getenv("MQ_ENGINE")
	rate, e := strconv.Atoi(os.Getenv("MQ_RATE"))
	if e != nil || (rate != 100 && rate != 300 && rate != 500 && rate != 700 && rate != 1000) || (engine != "mirza" && engine != "quic-go") {
		t.Fatal("invalid paced case")
	}
	p := newRateTrial(t, rate)
	p.batchDiag = os.Getenv("MQ_BATCH_DIAG") == "1"
	p.slotMode = os.Getenv("MQ_OFFER_MODE") == "slot"
	if p.slotMode && engine != "mirza" {
		t.Fatal("slot mode is Mirza-only")
	}
	defer p.stop()
	if engine == "mirza" {
		p.mirza()
	} else {
		p.external()
	}
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	var r0, r1 syscall.Rusage
	if e := syscall.Getrusage(syscall.RUSAGE_SELF, &r0); e != nil {
		t.Fatal(e)
	}
	p.start = time.Now()
	close(p.begin)
	p.wait(p.done, "paced sender")
	timer := time.NewTimer(max(0, time.Until(p.start.Add(rateDuration+rateDrain))))
	defer timer.Stop()
	select {
	case <-timer.C:
	case e := <-p.faults:
		t.Fatal(e)
	case <-p.ctx.Done():
		t.Fatal(p.ctx.Err())
	}
	measured := time.Since(p.start)
	if e := syscall.Getrusage(syscall.RUSAGE_SELF, &r1); e != nil {
		t.Fatal(e)
	}
	runtime.ReadMemStats(&m1)
	select {
	case e := <-p.faults:
		t.Fatal(e)
	default:
	}
	p.stop()
	for i, l := range p.mirzaLoops {
		side := "client"
		if i == 1 {
			side = "server"
		}
		s := l.Stats() // owner has joined; no concurrent reads
		if p.batchDiag {
			b, ok := l.SharedBatchStats()
			if !ok {
				t.Fatal("expected shared UDP batch")
			}
			t.Logf("MQBATCH side=%s send_calls=%d recv_calls=%d tx_packets=%d rx_packets=%d gso_messages=%d gso_packets=%d gro_packets=%d gso_fallbacks=%d", side, b.SendCalls, b.ReceiveCalls, b.SentPackets, b.ReceivedPackets, b.GSOMessages, b.GSOPackets, b.GROPackets, b.GSOFallbacks)
		}
		t.Logf("MQLOOP side=%s waits=%d immediate=%d read=%d write=%d app=%d timer=%d arms=%d iterations=%d", side, s.Waits, s.ImmediateWaits, s.ReadReady, s.WriteReady, s.AppWake, s.TimerWake, s.TimerArms, s.Iterations)
	}
	select {
	case e := <-p.faults:
		t.Fatal(e)
	default:
	}
	if p.batchDiag {
		mode := "continuous"
		if p.slotMode {
			mode = "slot"
		}
		var multi uint64
		for _, n := range p.histogram[2:] {
			multi += n
		}
		t.Logf("MQOFFER mode=%s attempts=%d offered=%d accepted=%d zero=%d single=%d multi=%d cwnd=%d pacing=%d quantum=%d socket=%d amp=%d", mode, p.attempts, p.offered, p.accepted, p.histogram[0], p.histogram[1], multi, p.blocks[transport.CongestionWindow], p.blocks[transport.PacingDeadline], p.blocks[transport.BatchQuantum], p.blocks[transport.SocketBackpressure], p.blocks[transport.AmplificationBlocked])
		t.Logf("MQHIST accepted_batch_counts=%v", p.histogram)
		if p.accepted != uint64(p.cursor.submitted) {
			t.Fatal("batch accounting mismatch")
		}
	}
	c, r := p.cursor, p.rx
	if c.submitted > c.total || r.received > c.submitted || r.ontime > r.received || r.invalid != 0 || r.duplicates != 0 {
		t.Fatalf("invalid accounting: %+v received=%d ontime=%d invalid=%d duplicate=%d", c, r.received, r.ontime, r.invalid, r.duplicates)
	}
	if c.submitted == 0 || r.received == 0 {
		t.Fatalf("no traffic: submitted=%d received=%d", c.submitted, r.received)
	}
	mbps := func(n int) float64 { return float64(n) * perfPayload * 8 / rateDuration.Seconds() / 1e6 }
	pct := func(n, d int) float64 { return 100 * float64(n) / float64(d) }
	cpu := cpuSeconds(r1) - cpuSeconds(r0)
	t.Logf("MQPACED engine=%s procs=%d host_cpus=%d target_Mbps=%d target_packets=%d submitted_packets=%d received_packets=%d ontime_packets=%d late_submission=%d after_cutoff=%d submitted_Mbps=%.6f received_Mbps=%.6f ontime_Mbps=%.6f source_shortfall_pct=%.6f delivery_missing_pct=%.6f total_missing_pct=%.6f cpu_s=%.6f cpu_pct_one_core=%.4f cpu_ms_per_MiB=%.6f alloc_B=%d mallocs=%d peak_rss_KiB=%d sender_done_ms=%.3f measured_ms=%.3f", engine, runtime.GOMAXPROCS(0), runtime.NumCPU(), rate, c.total, c.submitted, r.received, r.ontime, c.late, r.afterCutoff, mbps(c.submitted), mbps(r.received), mbps(r.ontime), pct(c.total-c.submitted, c.total), pct(c.submitted-r.received, c.submitted), pct(c.total-r.received, c.total), cpu, 100*cpu/measured.Seconds(), 1000*cpu/(float64(r.received*perfPayload)/(1<<20)), m1.TotalAlloc-m0.TotalAlloc, m1.Mallocs-m0.Mallocs, r1.Maxrss, float64(p.senderDone)/1e6, float64(measured)/1e6)
	// Source shortfall and DATAGRAM loss are measured outcomes, not concealed by
	// retries or an arbitrary pass threshold. Keep the actual CSV values.
}

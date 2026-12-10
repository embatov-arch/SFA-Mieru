package quic

import (
	"errors"
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/utils"
	"github.com/sagernet/quic-go/internal/wire"
)

func txBatchFrame(size int, id byte) *wire.DatagramFrame {
	data := make([]byte, size)
	if size != 0 {
		data[0] = id
	}
	return &wire.DatagramFrame{DataLenPresent: true, Data: data}
}

func TestDatagramTXBatchFIFO(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
	p := &packetPacker{datagramQueue: q, maxDatagramFrameSize: 1200}
	var frames [32]*wire.DatagramFrame
	for i := range frames {
		frames[i] = txBatchFrame(20, byte(i))
		if err := q.Add(frames[i]); err != nil {
			t.Fatal(err)
		}
	}
	if q.Peek() != frames[0] || q.sendQueue.Len() != 32 {
		t.Fatal("app-limited Peek changed queue")
	}
	var pl payload
	last := p.appendDatagrams(&pl, 3*22, 1)
	if pl.numDatagramFrames != 3 || pl.length != 66 || last != frames[2] || q.sendQueue.Len() != 29 {
		t.Fatalf("count=%d length=%d queue=%d", pl.numDatagramFrames, pl.length, q.sendQueue.Len())
	}
	for i, frame := range pl.frames {
		if frame.Frame != frames[i] {
			t.Fatal("FIFO or ownership changed")
		}
	}
	if q.sendQueue.PeekFront() != frames[3] || !frames[3].DataLenPresent || p.peekTimes != 1 {
		t.Fatal("deferred frame changed")
	}
	pl = payload{}
	p.appendDatagrams(&pl, 1200, 1)
	if pl.numDatagramFrames != 29 || !q.sendQueue.Empty() || p.peekTimes != 0 {
		t.Fatal("remaining batch")
	}
	for i, frame := range pl.frames {
		if frame.Frame != frames[i+3] {
			t.Fatal("remaining FIFO")
		}
	}
}

func TestDatagramTXBatchLengthAndDrop(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
	p := &packetPacker{datagramQueue: q, maxDatagramFrameSize: 100}
	tooLarge := txBatchFrame(120, 1)
	fitsWithoutLength := txBatchFrame(20, 2)
	next := txBatchFrame(10, 3)
	for _, f := range []*wire.DatagramFrame{tooLarge, fitsWithoutLength, next} {
		if err := q.Add(f); err != nil {
			t.Fatal(err)
		}
	}
	var pl payload
	last := p.appendDatagrams(&pl, 21, 1)
	if last != fitsWithoutLength || last.DataLenPresent || pl.length != 21 || pl.numDatagramFrames != 1 || q.sendQueue.Len() != 1 || q.sendQueue.PeekFront() != next {
		t.Fatal("peer limit, length omission or FIFO changed")
	}
	pl = payload{}
	p.appendDatagrams(&pl, 1200, 1)
	if pl.numDatagramFrames != 1 || !q.sendQueue.Empty() {
		t.Fatal("next frame lost")
	}
}

func TestDatagramTXBatchPeekLimit(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
	p := &packetPacker{datagramQueue: q, maxDatagramFrameSize: 1200}
	large, small := txBatchFrame(30, 1), txBatchFrame(1, 2)
	if err := q.Add(large); err != nil {
		t.Fatal(err)
	}
	if err := q.Add(small); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < DatagramFrameMaxPeekTimes; i++ {
		pl := payload{ack: &wire.AckFrame{}, length: 10}
		if p.appendDatagrams(&pl, 15, 1) != nil || q.sendQueue.Len() != 2 || !large.DataLenPresent {
			t.Fatal("early discard")
		}
	}
	pl := payload{ack: &wire.AckFrame{}, length: 10}
	if p.appendDatagrams(&pl, 15, 1) != small || !q.sendQueue.Empty() || p.peekTimes != 0 {
		t.Fatal("peek limit")
	}
}

func TestDatagramTXBatchWakeAndClose(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
	p := &packetPacker{datagramQueue: q, maxDatagramFrameSize: 1200}
	for i := 0; i < maxDatagramSendQueueLen; i++ {
		if err := q.Add(txBatchFrame(10, byte(i))); err != nil {
			t.Fatal(err)
		}
	}
	const writers = 8
	started := make(chan struct{}, writers)
	done := make(chan error, writers)
	for i := 0; i < writers; i++ {
		go func(id int) { started <- struct{}{}; done <- q.Add(txBatchFrame(10, byte(32+id))) }(i)
	}
	for i := 0; i < writers; i++ {
		<-started
	}
	select {
	case err := <-done:
		t.Fatalf("full queue accepted writer: %v", err)
	default:
	}
	// Let producers reach the already-full queue before the single batch wakeup.
	time.Sleep(10 * time.Millisecond)
	var pl payload
	p.appendDatagrams(&pl, 1200, 1)
	if pl.numDatagramFrames != 32 {
		t.Fatal("initial group")
	}
	deadline := time.After(5 * time.Second)
	for i := 0; i < writers; i++ {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-deadline:
			t.Fatal("producer stranded after batch dequeue")
		}
	}
	pl = payload{}
	p.appendDatagrams(&pl, 1200, 1)
	if pl.numDatagramFrames != writers || !q.sendQueue.Empty() {
		t.Fatal("writer frames lost")
	}
	for i := 0; i < maxDatagramSendQueueLen; i++ {
		if err := q.Add(txBatchFrame(1, 0)); err != nil {
			t.Fatal(err)
		}
	}
	go func() { done <- q.Add(txBatchFrame(1, 0)) }()
	failure := errors.New("closed")
	q.CloseWithError(failure)
	select {
	case err := <-done:
		if !errors.Is(err, failure) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("close stranded writer")
	}
}

func BenchmarkDatagramTXBatchPack(b *testing.B) {
	for _, tc := range []struct {
		name   string
		budget protocol.ByteCount
	}{{"single", 22}, {"batch", 1200}} {
		b.Run(tc.name, func(b *testing.B) {
			q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
			p := &packetPacker{datagramQueue: q, maxDatagramFrameSize: 1200}
			var frames [32]*wire.DatagramFrame
			for i := range frames {
				frames[i] = txBatchFrame(20, byte(i))
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				for _, f := range frames {
					f.DataLenPresent = true
					q.sendQueue.PushBack(f)
				}
				for !q.sendQueue.Empty() {
					pl := payload{}
					p.appendDatagrams(&pl, tc.budget, 1)
				}
			}
		})
	}
}

func TestDatagramTXBatchAdmission(t *testing.T) {
	notifications := 0
	q := newDatagramQueue(func() {
		notifications++
	}, utils.DefaultLogger, nil)

	var frames [32]*wire.DatagramFrame
	for i := range frames {
		frames[i] = txBatchFrame(20, byte(i))
	}

	n, err := q.AddBatch(frames[:])
	if n != 32 || err != nil || notifications != 1 {
		t.Fatal(n, err, notifications)
	}

	if q.sendQueue.Len() != 32 {
		t.Fatal("incorrect queue size")
	}

	for _, want := range frames {
		if q.sendQueue.PopFront() != want {
			t.Fatal("FIFO changed")
		}
	}

	failure := errors.New("closed")
	q.CloseWithError(failure)
	n, err = q.AddBatch(frames[:])
	if n != 0 || !errors.Is(err, failure) {
		t.Fatal(n, err)
	}
}

func TestDatagramTXBatchPartialAdmission(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)

	for i := 0; i < 31; i++ {
		if err := q.Add(txBatchFrame(1, byte(i))); err != nil {
			t.Fatal(err)
		}
	}

	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)

	go func() {
		n, err := q.AddBatch([]*wire.DatagramFrame{
			txBatchFrame(1, 31),
			txBatchFrame(1, 32),
		})
		done <- result{n, err}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		q.sendMx.Lock()
		full := q.sendQueue.Len() == 32
		q.sendMx.Unlock()
		if full {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("batch did not fill available slot")
		}
		time.Sleep(time.Millisecond)
	}

	failure := errors.New("closed")
	q.CloseWithError(failure)

	select {
	case got := <-done:
		if got.n != 1 || !errors.Is(got.err, failure) {
			t.Fatal(got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked batch did not exit")
	}
}

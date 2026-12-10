package quic

import (
	"context"
	"errors"
	"github.com/sagernet/quic-go/internal/utils"
	"github.com/sagernet/quic-go/internal/wire"
	"testing"
	"time"
)

func TestDatagramBatchFIFO(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
	for i := 0; i < 129; i++ {
		q.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte{byte(i)}})
	}
	if len(q.rcvQueue) != 128 {
		t.Fatal(len(q.rcvQueue))
	}
	original := q.rcvQueue[0]
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var batch [64][]byte
	for start := 0; start < 128; start += 64 {
		n, err := q.ReceiveBatch(ctx, batch[:])
		if n != 64 || err != nil {
			t.Fatalf("count=%d error=%v", n, err)
		}
		for i := 0; i < n; i++ {
			if len(batch[i]) != 1 || batch[i][0] != byte(start+i) {
				t.Fatal(start + i)
			}
		}
		if start == 0 && &batch[0][0] != &original[0] {
			t.Fatal("payload copied")
		}
	}
	if len(q.rcvQueue) != 0 {
		t.Fatal("queue not drained")
	}
}

func TestDatagramBatchPartialAndSingle(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	q.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte{1}})
	var batch [64][]byte
	n, err := q.ReceiveBatch(ctx, batch[:])
	if n != 1 || err != nil || batch[0][0] != 1 {
		t.Fatalf("%d %v", n, err)
	}
	q.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte{2}})
	data, err := q.Receive(ctx)
	if err != nil || data[0] != 2 {
		t.Fatal(data, err)
	}
	q.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte{}})
	n, err = q.ReceiveBatch(ctx, batch[:])
	if n != 1 || err != nil || len(batch[0]) != 0 {
		t.Fatal(n, err)
	}
}

func TestDatagramBatchCancelClose(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var batch [64][]byte
	if n, err := q.ReceiveBatch(ctx, batch[:]); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatal(n, err)
	}
	failure := errors.New("closed")
	q.CloseWithError(failure)
	if n, err := q.ReceiveBatch(context.Background(), batch[:]); n != 0 || !errors.Is(err, failure) {
		t.Fatal(n, err)
	}
}

func TestDatagramBatchConcurrent(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*5)
	defer cancel()
	done := make(chan error, 1)
	ack := make(chan struct{})
	go func() {
		var batch [64][]byte
		for i := 0; i < 100; i++ {
			n, err := q.ReceiveBatch(ctx, batch[:])
			if err != nil {
				done <- err
				return
			}
			if n != 1 || batch[0][0] != byte(i) {
				done <- errors.New("order")
				return
			}
			ack <- struct{}{}
		}
		done <- nil
	}()
	for i := 0; i < 100; i++ {
		q.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte{byte(i)}})
		select {
		case <-ack:
		case err := <-done:
			t.Fatal(err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func BenchmarkDatagramBatchDequeue(b *testing.B) {
	for _, size := range []int{1, 16, 64} {
		b.Run(fmtBatchSize(size), func(b *testing.B) {
			q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
			payload := make([]byte, 1200)
			var slots [128][]byte
			for i := range slots {
				slots[i] = payload
			}
			var batch [64][]byte
			ctx := context.Background()
			b.ReportAllocs()
			b.SetBytes(128 * 1200)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				for j := range slots {
					slots[j] = payload
				}
				q.rcvQueue = slots[:]
				for j := 0; j < 128; j += size {
					if n, err := q.ReceiveBatch(ctx, batch[:size]); n != size || err != nil {
						b.Fatal(n, err)
					}
				}
			}
		})
	}
}
func fmtBatchSize(n int) string {
	if n == 1 {
		return "single"
	}
	if n == 16 {
		return "batch16"
	}
	return "batch64"
}

// The parser borrows the input. Only the queue creates independent storage.
// Dequeue must preserve that storage after the original input is reused.
func TestDatagramBatchTransfer(t *testing.T) {
	for _, batch := range []bool{false, true} {
		q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
		input := []byte{1, 2, 3}
		f, consumed, err := wire.NewFrameParser(true, false, false).ParseDatagramFrame(0x30, input, 1)
		if err != nil || consumed != len(input) || len(f.Data) != len(input) {
			t.Fatalf("parse: %d %v", consumed, err)
		}
		if &f.Data[0] != &input[0] || cap(f.Data) != len(f.Data) {
			t.Fatal("parser copied payload or exposed excess capacity")
		}
		q.HandleDatagramFrame(f)
		owned := q.rcvQueue[0]
		if &owned[0] == &input[0] {
			t.Fatal("queue retained borrowed input")
		}
		clear(input)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		var got []byte
		if batch {
			var dst [64][]byte
			n, err := q.ReceiveBatch(ctx, dst[:])
			if err != nil || n != 1 {
				cancel()
				t.Fatal(n, err)
			}
			got = dst[0]
		} else {
			got, err = q.Receive(ctx)
			if err != nil {
				cancel()
				t.Fatal(err)
			}
		}
		cancel()
		if len(got) != 3 || &got[0] != &owned[0] || got[0] != 1 || got[1] != 2 || got[2] != 3 {
			t.Fatalf("payload copied or corrupted: %v", got)
		}
	}
}

func TestDatagramBatchDropWithoutPayloadAllocation(t *testing.T) {
	logger := utils.DefaultLogger.WithPrefix("datagram-test")
	logger.SetLogLevel(utils.LogLevelNothing)
	q := newDatagramQueue(func() {}, logger, nil)
	q.rcvQueue = make([][]byte, maxDatagramRcvQueueLen)
	f := &wire.DatagramFrame{Data: make([]byte, 1200)}
	if n := testing.AllocsPerRun(1000, func() { q.HandleDatagramFrame(f) }); n != 0 {
		t.Fatalf("full queue allocated: %v", n)
	}
	if len(q.rcvQueue) != maxDatagramRcvQueueLen {
		t.Fatal("queue exceeded its limit")
	}
}

func TestDatagramBatchBorrowedFrameBounds(t *testing.T) {
	parser := wire.NewFrameParser(true, false, false)
	// Length-prefixed payload followed by an unrelated frame byte.
	input := []byte{2, 11, 22, 1}
	f, consumed, err := parser.ParseDatagramFrame(0x31, input, 1)
	if err != nil || consumed != 3 || len(f.Data) != 2 || cap(f.Data) != 2 || &f.Data[0] != &input[1] {
		t.Fatalf("invalid payload view: %v %d %v", f, consumed, err)
	}
	if _, _, err := parser.ParseDatagramFrame(0x31, []byte{3, 11}, 1); err == nil {
		t.Fatal("accepted truncated datagram")
	}
}

func BenchmarkDatagramBatchIngress(b *testing.B) {
	for _, name := range []string{"accepted", "full"} {
		b.Run(name, func(b *testing.B) {
			logger := utils.DefaultLogger.WithPrefix("datagram-bench")
			logger.SetLogLevel(utils.LogLevelNothing)
			q := newDatagramQueue(func() {}, logger, nil)
			parser := wire.NewFrameParser(true, false, false)
			input := make([]byte, 1200)
			var slots [128][]byte
			ctx := context.Background()
			if name == "full" {
				q.rcvQueue = slots[:]
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				f, _, err := parser.ParseDatagramFrame(0x30, input, 1)
				if err != nil {
					b.Fatal(err)
				}
				if name == "accepted" {
					q.rcvQueue = slots[:0]
				}
				q.HandleDatagramFrame(f)
				if name == "accepted" {
					if _, err := q.Receive(ctx); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	}
}

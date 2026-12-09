package udprecv

import (
	"context"
	"errors"
	"io"
	"testing"
)

func TestLoopOrder(t *testing.T) {
	n, handled := 0, 0
	err := Loop(context.Background(), func(context.Context) ([]byte, error) {
		if n == 10000 {
			return nil, io.EOF
		}
		n++
		return []byte{byte(n)}, nil
	}, func(b []byte) error {
		handled++
		if b[0] != byte(handled) {
			t.Fatalf("out of order at %d", handled)
		}
		return nil
	})
	if !errors.Is(err, io.EOF) || handled != 10000 {
		t.Fatalf("handled %d: %v", handled, err)
	}
}

func TestLoopStopsOnHandlerError(t *testing.T) {
	failure := errors.New("bad message")
	n := 0
	err := Loop(context.Background(), func(context.Context) ([]byte, error) {
		n++
		return []byte{1}, nil
	}, func([]byte) error { return failure })
	if !errors.Is(err, failure) || n != 1 {
		t.Fatalf("received %d: %v", n, err)
	}
}

func TestLoopCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := Loop(ctx, func(ctx context.Context) ([]byte, error) {
		return nil, ctx.Err()
	}, func([]byte) error { t.Fatal("unexpected message"); return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func BenchmarkLoop(b *testing.B) {
	n := 0
	payload := make([]byte, 1200)
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	_ = Loop(context.Background(), func(context.Context) ([]byte, error) {
		if n == b.N {
			return nil, io.EOF
		}
		n++
		return payload, nil
	}, func([]byte) error { return nil })
}

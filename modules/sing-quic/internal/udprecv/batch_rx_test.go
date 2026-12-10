package udprecv

import (
	"context"
	"errors"
	"io"
	"testing"
)

func TestLoopBatchOrder(t *testing.T) {
	sent, seen := 0, 0
	err := LoopBatch(context.Background(), func(_ context.Context, dst [][]byte) (int, error) {
		if sent == 130 {
			return 0, io.EOF
		}
		n := min(len(dst), 130-sent)
		for i := 0; i < n; i++ {
			dst[i] = []byte{byte(sent)}
			sent++
		}
		return n, nil
	}, func(p []byte) error {
		if p[0] != byte(seen) {
			t.Fatal(seen, p)
		}
		seen++
		return nil
	})
	if !errors.Is(err, io.EOF) || seen != 130 {
		t.Fatal(seen, err)
	}
}
func TestLoopBatchStops(t *testing.T) {
	failure := errors.New("handler")
	seen := 0
	err := LoopBatch(context.Background(), func(_ context.Context, dst [][]byte) (int, error) {
		for i := 0; i < 3; i++ {
			dst[i] = []byte{byte(i)}
		}
		return 3, nil
	}, func(p []byte) error { seen++; return failure })
	if !errors.Is(err, failure) || seen != 1 {
		t.Fatal(seen, err)
	}
}

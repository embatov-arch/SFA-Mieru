package udprecv

import (
	"context"
	"fmt"
)

// Loop uses the existing receive goroutine. It never creates a goroutine or
// an intermediate queue for individual datagrams.
func Loop(ctx context.Context, receive func(context.Context) ([]byte, error), handle func([]byte) error) error {
	for {
		message, err := receive(ctx)
		if err != nil {
			return fmt.Errorf("receive message: %w", err)
		}
		if err := handle(message); err != nil {
			return fmt.Errorf("handle message: %w", err)
		}
	}
}

// LoopBatch uses the existing receive goroutine and a reusable array of slice
// descriptors. No payload is copied and no intermediate queue is introduced.
func LoopBatch(ctx context.Context, receive func(context.Context, [][]byte) (int, error), handle func([]byte) error) error {
	var batch [64][]byte
	for {
		n, err := receive(ctx, batch[:])
		if err != nil {
			return fmt.Errorf("receive message: %w", err)
		}
		if n <= 0 || n > len(batch) {
			return fmt.Errorf("invalid datagram batch count: %d", n)
		}
		for i := 0; i < n; i++ {
			if err := context.Cause(ctx); err != nil {
				clear(batch[:n])
				return fmt.Errorf("receive message: %w", err)
			}
			message := batch[i]
			batch[i] = nil
			if err := handle(message); err != nil {
				clear(batch[:n])
				return fmt.Errorf("handle message: %w", err)
			}
		}
	}
}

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

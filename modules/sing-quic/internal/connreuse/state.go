package connreuse

import (
	"os"
	"sync"
)

func Active(transportDone, proxyDone <-chan struct{}) bool {
	select {
	case <-transportDone:
		return false
	default:
	}
	select {
	case <-proxyDone:
		return false
	default:
		return true
	}
}

// Caller holds the session lock. The proxy signal prevents new sessions
// during the interval between deciding to close and closing the transport.
func MarkClosed(done chan struct{}, stored *error, err error) bool {
	select {
	case <-done:
		return false
	default:
	}
	*stored = err
	close(done)
	return true
}
func AcquireStream(mu *sync.RWMutex, done <-chan struct{}, streams *int) bool {
	mu.Lock()
	defer mu.Unlock()
	select {
	case <-done:
		return false
	default:
	}
	*streams++
	return true
}

// UpdateIdle performs accounting and closing atomically, but closes transport
// outside the session lock, as in the original implementation.
func UpdateIdle(mu *sync.RWMutex, update func(), idle func() bool, mark func(error) bool, closeTransport func()) {
	mu.Lock()
	if update != nil {
		update()
	}
	closed := idle() && mark(os.ErrClosed)
	mu.Unlock()
	if closed {
		closeTransport()
	}
}
func CloseSessions[K comparable, T any](mu *sync.RWMutex, sessions *map[K]*T, mark func(error) bool, closeSession func(*T, error), closeTransport func(), err error) {
	mu.Lock()
	if !mark(err) {
		mu.Unlock()
		return
	}
	old := *sessions
	*sessions = make(map[K]*T)
	mu.Unlock()
	for _, session := range old {
		closeSession(session, err)
	}
	closeTransport()
}

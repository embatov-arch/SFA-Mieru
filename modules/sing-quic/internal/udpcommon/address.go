package udpcommon

import "sync"

// AddressCache stores only the most recently converted address.
// It is safe for concurrent packet reads and writes.
type AddressCache[K comparable, V any] struct {
	mu    sync.Mutex
	valid bool
	key   K
	value V
}

func (c *AddressCache[K, V]) Get(key K, convert func(K) V) V {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.valid && c.key == key {
		return c.value
	}

	value := convert(key)
	c.key = key
	c.value = value
	c.valid = true
	return value
}

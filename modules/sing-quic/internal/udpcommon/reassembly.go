package udpcommon

import (
	"github.com/sagernet/sing/common/cache"
	"sync"
)

// Reuse the existing expiring LRU, not a second cache or background worker.
// One mutex protects lookup, fragment ownership and eviction as a transaction.
type Defragger[T any] struct {
	mu      sync.Mutex
	packets *cache.LruCache[uint16, *packetItem[T]]
	release func(*T)
}
type packetItem[T any] struct {
	parts []*T
	count int
}

func NewDefragger[T any](release func(*T)) *Defragger[T] {
	d := &Defragger[T]{release: release}
	d.packets = cache.New(
		cache.WithAge[uint16, *packetItem[T]](10),
		cache.WithUpdateAgeOnGet[uint16, *packetItem[T]](),
		cache.WithEvict[uint16, *packetItem[T]](func(_ uint16, item *packetItem[T]) { d.releaseAll(item.parts) }),
	)
	return d
}
func (d *Defragger[T]) releaseAll(parts []*T) {
	for _, p := range parts {
		if p != nil {
			d.release(p)
		}
	}
}

// Feed takes ownership of m. combine borrows all completed fragments and
// returns a separately owned message (or nil for an empty payload).
func (d *Defragger[T]) Feed(m *T, id uint16, index, total uint8, combine func([]*T) *T) *T {
	if total <= 1 {
		return m
	}
	if index >= total {
		d.release(m)
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	item, _ := d.packets.LoadOrStore(id, func() *packetItem[T] { return new(packetItem[T]) })
	if len(item.parts) != int(total) {
		d.releaseAll(item.parts)
		item.parts = make([]*T, int(total))
		item.count = 0
	}
	if item.parts[index] != nil {
		d.release(m)
		return nil
	}
	item.parts[index] = m
	item.count++
	if item.count != int(total) {
		return nil
	}
	result := combine(item.parts)
	d.releaseAll(item.parts)
	item.parts = nil
	item.count = 0
	return result
}

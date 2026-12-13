package congestion

// MaxFilter is the three-sample Nichols windowed max filter from ngtcp2_wf.c.
// Time can be a round counter rather than nanoseconds; it must be monotonic.
// Fixed storage, no allocations or per-packet queue.
type MaxFilter struct {
	window  uint64
	samples [3]filterSample
}
type filterSample struct{ value, ts uint64 }

func NewMaxFilter(window uint64) MaxFilter { return MaxFilter{window: window} }
func (f *MaxFilter) Best() uint64          { return f.samples[0].value }
func (f *MaxFilter) Update(value, ts uint64) {
	s := filterSample{value, ts}
	a := &f.samples
	if a[0].value <= value || ts-a[2].ts > f.window {
		a[0], a[1], a[2] = s, s, s
		return
	}
	if a[1].value <= value {
		a[1], a[2] = s, s
	} else if a[2].value <= value {
		a[2] = s
	}
	if ts-a[1].ts > f.window {
		a[0], a[1], a[2] = a[2], s, s
		return
	}
	if ts-a[0].ts > f.window {
		a[0], a[1], a[2] = a[1], a[2], s
		return
	}
	if a[0].value == a[1].value && ts-a[0].ts > f.window/4 {
		a[1], a[2] = s, s
		return
	}
	if a[1].value == a[2].value && ts-a[0].ts > f.window/2 {
		a[2] = s
	}
}

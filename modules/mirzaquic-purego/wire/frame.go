package wire

// Frame codec follows ngtcp2 lib/ngtcp2_pkt.c and RFC 9000 section 19,
// plus RFC 9221 DATAGRAM. It does not enforce connection-state rules.
const (
	FramePadding            uint64 = 0x00
	FramePing               uint64 = 0x01
	FrameAck                uint64 = 0x02
	FrameAckECN             uint64 = 0x03
	FrameResetStream        uint64 = 0x04
	FrameStopSending        uint64 = 0x05
	FrameCrypto             uint64 = 0x06
	FrameNewToken           uint64 = 0x07
	FrameStream             uint64 = 0x08 // low bits: OFF=4, LEN=2, FIN=1
	FrameMaxData            uint64 = 0x10
	FrameMaxStreamData      uint64 = 0x11
	FrameMaxStreamsBidi     uint64 = 0x12
	FrameMaxStreamsUni      uint64 = 0x13
	FrameDataBlocked        uint64 = 0x14
	FrameStreamDataBlocked  uint64 = 0x15
	FrameStreamsBlockedBidi uint64 = 0x16
	FrameStreamsBlockedUni  uint64 = 0x17
	FrameNewConnectionID    uint64 = 0x18
	FrameRetireConnectionID uint64 = 0x19
	FramePathChallenge      uint64 = 0x1a
	FramePathResponse       uint64 = 0x1b
	FrameConnectionClose    uint64 = 0x1c
	FrameApplicationClose   uint64 = 0x1d
	FrameHandshakeDone      uint64 = 0x1e
	FrameDatagram           uint64 = 0x30
	FrameDatagramLen        uint64 = 0x31
)

// Data and ACK ranges alias the decrypted input packet. The caller must retain
// that buffer until it consumes the frame. No allocation or copy on decode.
type Frame struct {
	Type                                                                  uint64
	StreamID, Offset, Value, ErrorCode, FinalSize, Trigger, RetirePriorTo uint64
	Data, ResetToken                                                      []byte
	Ack                                                                   AckFrame
	Padding                                                               int
}

func (f Frame) IsStream() bool { return f.Type >= 8 && f.Type <= 15 }
func (f Frame) Fin() bool      { return f.IsStream() && f.Type&1 != 0 }
func (f Frame) AckEliciting() bool {
	return f.Type != FramePadding && f.Type != FrameAck && f.Type != FrameAckECN && f.Type != FrameConnectionClose && f.Type != FrameApplicationClose
}

// AckRange is inclusive. ACK ranges are descending, separated by at least one
// missing packet. Keep encoded extra ranges in the packet, not a heap slice.
type AckRange struct{ Smallest, Largest uint64 }
type AckFrame struct {
	Largest, Delay, FirstRange, RangeCount uint64
	Ranges                                 []byte // exactly RangeCount pairs of gap, range length
	ECN                                    [3]uint64
}
type AckIterator struct {
	low       uint64
	remaining uint64
	raw       []byte
	first     bool
	largest   uint64
}

func (a AckFrame) Iterator() AckIterator {
	return AckIterator{low: a.FirstRange, remaining: a.RangeCount, raw: a.Ranges, first: true, largest: a.Largest}
}
func (it *AckIterator) Next() (AckRange, bool, error) {
	if it.first {
		it.first = false
		if it.low > it.largest {
			return AckRange{}, false, ErrInvalid
		}
		it.low = it.largest - it.low
		return AckRange{it.low, it.largest}, true, nil
	}
	if it.remaining == 0 {
		if len(it.raw) != 0 {
			return AckRange{}, false, ErrInvalid
		}
		return AckRange{}, false, nil
	}
	gap, n, e := ReadVarint(it.raw)
	if e != nil {
		return AckRange{}, false, e
	}
	it.raw = it.raw[n:]
	l, n, e := ReadVarint(it.raw)
	if e != nil {
		return AckRange{}, false, e
	}
	it.raw = it.raw[n:]
	if it.low < 2 || gap > it.low-2 {
		return AckRange{}, false, ErrInvalid
	}
	hi := it.low - gap - 2
	if l > hi {
		return AckRange{}, false, ErrInvalid
	}
	it.low = hi - l
	it.remaining--
	return AckRange{it.low, hi}, true, nil
}

type frameReader struct {
	b   []byte
	pos int
	err error
}

func (r *frameReader) v() uint64 {
	if r.err != nil {
		return 0
	}
	v, n, e := ReadVarint(r.b[r.pos:])
	if e != nil {
		r.err = e
		return 0
	}
	r.pos += n
	return v
}
func (r *frameReader) take(n uint64) []byte {
	if r.err != nil {
		return nil
	}
	if n > uint64(len(r.b)-r.pos) {
		r.err = ErrTruncated
		return nil
	}
	p := r.b[r.pos : r.pos+int(n)]
	r.pos += int(n)
	return p
}
func (r *frameReader) sized() []byte { n := r.v(); return r.take(n) }
func (r *frameReader) rest() []byte  { return r.take(uint64(len(r.b) - r.pos)) }
func (r *frameReader) invalid() {
	if r.err == nil {
		r.err = ErrInvalid
	}
}

func ParseFrame(b []byte) (Frame, int, error) {
	r := frameReader{b: b}
	f := Frame{Type: r.v()}
	if r.err != nil {
		return Frame{}, 0, r.err
	}
	// RFC 9000 requires minimal encoding of the frame type itself.
	if r.pos != VarintLen(f.Type) {
		return Frame{}, 0, ErrInvalid
	}
	switch f.Type {
	case FramePadding:
		for r.pos < len(b) && b[r.pos] == 0 {
			r.pos++
		}
		f.Padding = r.pos
	case FramePing, FrameHandshakeDone:
	case FrameAck, FrameAckECN:
		a := &f.Ack
		a.Largest = r.v()
		a.Delay = r.v()
		a.RangeCount = r.v()
		a.FirstRange = r.v()
		if r.err == nil && (a.FirstRange > a.Largest || a.RangeCount > uint64((len(b)-r.pos)/2)) {
			r.invalid()
		}
		start := r.pos
		low := a.Largest - a.FirstRange
		for i := uint64(0); i < a.RangeCount && r.err == nil; i++ {
			gap, l := r.v(), r.v()
			if r.err != nil {
				break
			}
			if low < 2 || gap > low-2 {
				r.invalid()
				break
			}
			hi := low - gap - 2
			if l > hi {
				r.invalid()
				break
			}
			low = hi - l
		}
		a.Ranges = b[start:r.pos]
		if f.Type == FrameAckECN {
			for i := range a.ECN {
				a.ECN[i] = r.v()
			}
		}
	case FrameResetStream:
		f.StreamID = r.v()
		f.ErrorCode = r.v()
		f.FinalSize = r.v()
	case FrameStopSending:
		f.StreamID = r.v()
		f.ErrorCode = r.v()
	case FrameCrypto:
		f.Offset = r.v()
		f.Data = r.sized()
		if uint64(len(f.Data)) > MaxVarint-f.Offset {
			r.invalid()
		}
	case FrameNewToken:
		f.Data = r.sized()
		if len(f.Data) == 0 {
			r.invalid()
		}
	case FrameMaxData, FrameDataBlocked, FrameRetireConnectionID:
		f.Value = r.v()
	case FrameMaxStreamsBidi, FrameMaxStreamsUni, FrameStreamsBlockedBidi, FrameStreamsBlockedUni:
		f.Value = r.v()
		if f.Value > 1<<60 {
			r.invalid()
		}
	case FrameMaxStreamData, FrameStreamDataBlocked:
		f.StreamID = r.v()
		f.Value = r.v()
	case FrameNewConnectionID:
		f.Value = r.v()
		f.RetirePriorTo = r.v()
		n := r.take(1)
		if len(n) == 1 {
			if n[0] == 0 || n[0] > 20 {
				r.invalid()
			} else {
				f.Data = r.take(uint64(n[0]))
				f.ResetToken = r.take(16)
			}
		}
		if f.RetirePriorTo > f.Value {
			r.invalid()
		}
	case FramePathChallenge, FramePathResponse:
		f.Data = r.take(8)
	case FrameConnectionClose, FrameApplicationClose:
		f.ErrorCode = r.v()
		if f.Type == FrameConnectionClose {
			f.Trigger = r.v()
		}
		f.Data = r.sized()
	case FrameDatagram:
		f.Data = r.rest()
	case FrameDatagramLen:
		f.Data = r.sized()
	default:
		if !f.IsStream() {
			return Frame{}, 0, ErrUnsupported
		}
		f.StreamID = r.v()
		if f.Type&4 != 0 {
			f.Offset = r.v()
		}
		if f.Type&2 != 0 {
			f.Data = r.sized()
		} else {
			f.Data = r.rest()
		}
		if uint64(len(f.Data)) > MaxVarint-f.Offset {
			r.invalid()
		}
	}
	if r.err != nil {
		return Frame{}, 0, r.err
	}
	return f, r.pos, nil
}

// AppendFrame uses the caller's packet buffer. On failure it returns the original
// length. STREAM/DATAGRAM without LEN must be the final frame of a packet.
func AppendFrame(dst []byte, f Frame) ([]byte, error) {
	start := len(dst)
	var err error
	v := func(n uint64) {
		if err == nil {
			dst, err = AppendVarint(dst, n)
		}
	}
	sized := func(b []byte) { v(uint64(len(b))); dst = append(dst, b...) }
	invalid := func() {
		if err == nil {
			err = ErrInvalid
		}
	}
	v(f.Type)
	switch f.Type {
	case FramePadding:
		if f.Padding < 1 || f.Padding > cap(dst)-len(dst)+1 {
			invalid()
		} else {
			n := len(dst)
			dst = dst[:n+f.Padding-1]
			clear(dst[n:])
		}
	case FramePing, FrameHandshakeDone:
	case FrameAck, FrameAckECN:
		a := f.Ack
		it := a.Iterator()
		for {
			_, ok, e := it.Next()
			if e != nil {
				err = e
				break
			}
			if !ok {
				break
			}
		}
		v(a.Largest)
		v(a.Delay)
		v(a.RangeCount)
		v(a.FirstRange)
		dst = append(dst, a.Ranges...)
		if f.Type == FrameAckECN {
			for _, n := range a.ECN {
				v(n)
			}
		}
	case FrameResetStream:
		v(f.StreamID)
		v(f.ErrorCode)
		v(f.FinalSize)
	case FrameStopSending:
		v(f.StreamID)
		v(f.ErrorCode)
	case FrameCrypto:
		if f.Offset > MaxVarint || uint64(len(f.Data)) > MaxVarint-f.Offset {
			invalid()
		}
		v(f.Offset)
		sized(f.Data)
	case FrameNewToken:
		if len(f.Data) == 0 {
			invalid()
		}
		sized(f.Data)
	case FrameMaxData, FrameDataBlocked, FrameRetireConnectionID:
		v(f.Value)
	case FrameMaxStreamsBidi, FrameMaxStreamsUni, FrameStreamsBlockedBidi, FrameStreamsBlockedUni:
		if f.Value > 1<<60 {
			invalid()
		}
		v(f.Value)
	case FrameMaxStreamData, FrameStreamDataBlocked:
		v(f.StreamID)
		v(f.Value)
	case FrameNewConnectionID:
		if len(f.Data) < 1 || len(f.Data) > 20 || len(f.ResetToken) != 16 || f.RetirePriorTo > f.Value {
			invalid()
		}
		v(f.Value)
		v(f.RetirePriorTo)
		dst = append(dst, byte(len(f.Data)))
		dst = append(dst, f.Data...)
		dst = append(dst, f.ResetToken...)
	case FramePathChallenge, FramePathResponse:
		if len(f.Data) != 8 {
			invalid()
		}
		dst = append(dst, f.Data...)
	case FrameConnectionClose, FrameApplicationClose:
		v(f.ErrorCode)
		if f.Type == FrameConnectionClose {
			v(f.Trigger)
		}
		sized(f.Data)
	case FrameDatagram:
		dst = append(dst, f.Data...)
	case FrameDatagramLen:
		sized(f.Data)
	default:
		if !f.IsStream() {
			err = ErrUnsupported
			break
		}
		if f.Offset > MaxVarint || uint64(len(f.Data)) > MaxVarint-f.Offset || f.Type&4 == 0 && f.Offset != 0 {
			invalid()
		}
		v(f.StreamID)
		if f.Type&4 != 0 {
			v(f.Offset)
		}
		if f.Type&2 != 0 {
			sized(f.Data)
		} else {
			dst = append(dst, f.Data...)
		}
	}
	if err != nil {
		return dst[:start], err
	}
	return dst, nil
}

// AppendAck emits a validated descending list of inclusive packet ranges.
// This is the sending-side counterpart of ngtcp2_pkt_validate_ack.
func AppendAck(dst []byte, delay uint64, ranges []AckRange, ecn *[3]uint64) ([]byte, error) {
	if len(ranges) == 0 || delay > MaxVarint {
		return dst, ErrInvalid
	}
	for i, r := range ranges {
		if r.Smallest > r.Largest || r.Largest > MaxVarint {
			return dst, ErrInvalid
		}
		if i > 0 {
			prev := ranges[i-1].Smallest
			if prev < 2 || r.Largest > prev-2 {
				return dst, ErrInvalid
			}
		}
	}
	t := FrameAck
	if ecn != nil {
		for _, v := range ecn {
			if v > MaxVarint {
				return dst, ErrInvalid
			}
		}
		t = FrameAckECN
	}
	dst, _ = AppendVarint(dst, t)
	for _, v := range [...]uint64{ranges[0].Largest, delay, uint64(len(ranges) - 1), ranges[0].Largest - ranges[0].Smallest} {
		dst, _ = AppendVarint(dst, v)
	}
	for i := 1; i < len(ranges); i++ {
		dst, _ = AppendVarint(dst, ranges[i-1].Smallest-ranges[i].Largest-2)
		dst, _ = AppendVarint(dst, ranges[i].Largest-ranges[i].Smallest)
	}
	if ecn != nil {
		for _, v := range ecn {
			dst, _ = AppendVarint(dst, v)
		}
	}
	return dst, nil
}

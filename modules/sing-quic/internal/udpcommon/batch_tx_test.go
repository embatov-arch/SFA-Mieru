package udpcommon

import (
	"bytes"
	"errors"
	"testing"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func txTestBuffers(count int) []*buf.Buffer {
	buffers := make([]*buf.Buffer, count)
	for i := range buffers {
		buffers[i] = buf.NewSize(64)
		buffers[i].Resize(16, 0)
		buffers[i].Write([]byte{byte(i)})
	}
	return buffers
}

func txCheckReleased(t *testing.T, buffers []*buf.Buffer) {
	t.Helper()
	for _, b := range buffers {
		if b.Start() != 0 || b.Len() != 0 {
			t.Fatal("buffer not released")
		}
	}
}

func TestUDPBatchFallback(t *testing.T) {
	buffers := txTestBuffers(6)
	var got []byte
	calls := 0
	err := WriteBatch(buffers, make([]M.Socksaddr, 6),
		func(b *buf.Buffer, _ M.Socksaddr) []byte {
			if b.Bytes()[0] == 3 {
				return nil
			}
			return b.Bytes()
		},
		func(group [][]byte) (int, error) {
			calls++
			if calls == 1 {
				got = append(got, group[0][0])
				return 1, &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1}
			}
			for _, p := range group {
				got = append(got, p[0])
			}
			return len(group), nil
		},
		func(b *buf.Buffer, _ M.Socksaddr) error {
			defer b.Release()
			got = append(got, b.Bytes()[0])
			return nil
		},
	)
	if err != nil || calls != 3 || !bytes.Equal(got, []byte{0, 1, 2, 3, 4, 5}) {
		t.Fatal(got, calls, err)
	}
	txCheckReleased(t, buffers)
}

func TestUDPBatchFailure(t *testing.T) {
	buffers := txTestBuffers(4)
	failure := errors.New("closed")
	err := WriteBatch(buffers, make([]M.Socksaddr, 4),
		func(b *buf.Buffer, _ M.Socksaddr) []byte { return b.Bytes() },
		func(_ [][]byte) (int, error) { return 1, failure },
		func(_ *buf.Buffer, _ M.Socksaddr) error {
			t.Fatal("unexpected retry")
			return nil
		},
	)
	if !errors.Is(err, failure) {
		t.Fatal(err)
	}
	txCheckReleased(t, buffers)
}

func TestUDPBatchGroupLimit(t *testing.T) {
	buffers := txTestBuffers(65)
	var groups []int
	var got []byte
	err := WriteBatch(buffers, make([]M.Socksaddr, len(buffers)),
		func(b *buf.Buffer, _ M.Socksaddr) []byte { return b.Bytes() },
		func(group [][]byte) (int, error) {
			groups = append(groups, len(group))
			for _, p := range group {
				got = append(got, p[0])
			}
			return len(group), nil
		},
		func(_ *buf.Buffer, _ M.Socksaddr) error {
			t.Fatal("unexpected fallback")
			return nil
		},
	)
	if err != nil || len(groups) != 3 || groups[0] != 32 || groups[1] != 32 || groups[2] != 1 || len(got) != 65 {
		t.Fatal(groups, got, err)
	}
	for i, v := range got {
		if v != byte(i) {
			t.Fatal("FIFO changed")
		}
	}
	txCheckReleased(t, buffers)
}

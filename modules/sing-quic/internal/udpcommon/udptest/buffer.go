package udptest

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type Reader interface {
	N.PacketReadWaiter
	N.PacketBatchReadWaitCreator
}

func CheckBufferReuse(
	t *testing.T,
	wire, payload []byte,
	expected M.Socksaddr,
	setup func(*testing.T, []byte) (Reader, *buf.Buffer),
) {
	t.Helper()
	for _, options := range []N.ReadWaitOptions{
		{},
		{FrontHeadroom: 8},
		{FrontHeadroom: 128},
		{RearHeadroom: 16},
		{FrontHeadroom: 128, RearHeadroom: 16},
	} {
		for _, batch := range []bool{false, true} {
			name := fmt.Sprintf(
				"front=%d/rear=%d/batch=%v",
				options.FrontHeadroom,
				options.RearHeadroom,
				batch,
			)

			t.Run(name, func(t *testing.T) {
				conn, original := setup(t, bytes.Clone(wire))

				if original.Start() < 8 {
					t.Fatal("received header space discarded")
				}

				reuse := original.Start() >= options.FrontHeadroom &&
					original.FreeLen() >= options.RearHeadroom

				var result *buf.Buffer
				var destination M.Socksaddr

				if batch {
					reader, ok := conn.CreatePacketBatchReadWaiter()
					if !ok {
						t.Fatal("batch reader unavailable")
					}

					options.BatchSize = 32
					reader.InitializeReadWaiter(options)

					buffers, destinations, err :=
						reader.WaitReadPackets()

					if err != nil {
						t.Fatal(err)
					}

					if len(buffers) != 1 ||
						len(destinations) != 1 {
						t.Fatal("invalid batch")
					}

					result = buffers[0]
					destination = destinations[0]
				} else {
					conn.InitializeReadWaiter(options)

					var err error
					result, destination, err =
						conn.WaitReadPacket()

					if err != nil {
						t.Fatal(err)
					}
				}

				defer result.Release()

				if (result == original) != reuse {
					t.Fatal("unexpected buffer allocation")
				}

				if !bytes.Equal(result.Bytes(), payload) {
					t.Fatal("payload corrupted")
				}

				if destination != expected {
					t.Fatal("destination mismatch")
				}

				if result.Start() < options.FrontHeadroom ||
					result.FreeLen() < options.RearHeadroom {
					t.Fatal("insufficient headroom")
				}
			})
		}
	}
}

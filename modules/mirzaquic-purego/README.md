# MirzaQUIC pure-Go port — stage 1

Not an interoperable QUIC implementation yet. No use of quic-go, CGo, or native ngtcp2 in this module. The existing native client is unchanged.

Reference: ngtcp2 commit `6a22a4d7a111f6b52391910e40ad3681a09cfb9c`; supplied control-bbr/adapter-1500/perf.networking.h (`coalesceGsoPackets`, `sendBatch`, `recvmsgWithTimeout`) and perf.ngtcp2.h (packet generation loop). This is an independently written Go implementation of the packet I/O behavior, not a translation of the full QUIC engine.

## Stage 1

One owner per UDP socket, caller-owned TX data, reusable message descriptors, scatter/gather GSO for contiguous equal-sized packets with the same destination, sendmmsg including variable-sized messages, recvmmsg and borrowed GRO slices. No packet padding required for GSO grouping, no per-packet goroutine, no internally queued TX data. Unsent prefix accounting: callers retain unsent suffix after partial success or EAGAIN. GSO fallback retries only when zero messages were accepted. No socket creation/mark/protect override. 4 MiB reusable RX workspace per Batch, not a QUIC window; later server should share workspace per socket instead of per connection. IPv4 and IPv6 unscoped addresses supported; scoped IPv6, ECN and local destination metadata, timers/netpoll integration and non-Linux platforms remain to implement. No assertion of zero-copy for encryption or complete QUIC.

## Remaining port, in dependency order

1. Packet codec, packet-number reconstruction, frame codec, TLS 1.3 QUIC handshake and key derivation, header protection, AEAD, transport parameters and packet spaces. RFC vectors and reference interoperability.
2. ACK range handling, sent-packet tracking, loss detection, PTO, retransmission ownership, stream states, flow control, DATAGRAM. Compare native state traces; do not borrow quic-go recovery logic.
3. Native congestion control and pacing: ngtcp2 rate sampling, BBRv2 state machine, CUBIC, Reno, timers and expiry ordering. Verify against original C state trajectories and golden traces. No new fixed application windows or duplicate rate limiter.
4. Full client/server event loops. Integrate batch I/O, ECN and path metadata, PMTUD, cancellation and ownership of unique application data through ACK/reset. Direct generation into owned packet buffers. Validate reference interop, loss, reordering, migration, key updates and idle CPU.
5. Same-harness one-way STREAM and DATAGRAM comparison with original ngtcp2: 200/500/1000/2000 Mbps, separate cutoff and drain, CPU/GByte, RSS, syscall count, actual offered and delivered bytes, same build/socket/MTU/CC settings. Fix any failed benchmark controls before drawing comparisons. Add higher rates and impaired paths once validated.
6. Only after transport acceptance: integrate with sing-quic/TUIC and then sing-box TUN. Keep Android and Linux compatibility, native builds intact until verified. No production replacement during this branch.

Local validation: Go 1.23.2 Linux amd64, CGO_ENABLED=0 tests with real UDP loopback, three runs, GSO/GRO observed; cross-compilation of package for Linux and Android arm64. Not an Android runtime test, not a QUIC benchmark.

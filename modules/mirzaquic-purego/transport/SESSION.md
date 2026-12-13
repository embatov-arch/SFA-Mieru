# Application session integration (stage 13)

This stage joins the existing Sender, Receiver, Engine, Recovery, stream.TX,
stream.RX, and TLS driver into a single-owner application session. It is not
a new transport layered over quic-go. No socket, timer, goroutine, Mutex or
second payload/packet ledger is created by Session.

## Negotiation and ownership

* Start Session only after TLS completion AND externally confirmed handshake
  and validated path. Caller supplies the exact local TLS parameters. Read
  peer transport parameters from the driver, including MAX_DATA, MAX_STREAM_DATA
  for the correct stream direction, MAX_STREAMS, ACK exponent/delay, idle and
  DATAGRAM limit. Reject a peer MTU smaller than configured sender MTU for now;
  path MTU changes must update the controller as well as packetizer.
* Open assigns sequential QUIC stream IDs. Peer stream IDs are checked against
  advertised MAX_STREAMS; allocate only the accessed peer stream, not every
  implicitly opened lower stream. Unidirectional permissions are checked.
* Write uses existing TX.Commit; ownership and ACK release are unchanged.
  The existing RX reassembly hands contiguous data synchronously to callbacks.
  Callbacks must consume synchronously and never reenter Session. Nil data
  callback discards bytes. No asynchronous application-read queue yet.
* Reset and STOP_SENDING terminate the appropriate direction using the actual
  committed final size. Validate incoming RESET final size and return consumed
  connection credit, including missing bytes. FIN/reset notifications occur
  once. StopReading suppresses further delivery and requests peer RESET.
* Release removes completed sending directions from the scheduler, returns
  peer stream-count credit once, and retains final-size tombstones for late
  packets. RESET must be ACKed before release. Tombstone compaction remains
  unfinished; do not treat this as bounded lifetime stream metadata yet.

## Flow control and reliable control frames

Source reference: ngtcp2 1.26.0 commit
`6a22a4d7a111f6b52391910e40ad3681a09cfb9c`, lib/ngtcp2_conn.c
(`ngtcp2_conn_extend_max_offset`, `ngtcp2_conn_extend_max_stream_offset`,
`conn_should_send_max_data`, `conn_should_send_max_stream_data`, and
MAX_STREAMS extension). MIT notice in ../wire/NGTCP2-LICENSE.txt.

Consumed bytes extend unsent receive credit. Use ngtcp2's threshold
`window < 4 * (unsent - advertised)` without multiplication overflow.
MAX_DATA and MAX_STREAM_DATA increase only after socket acceptance of the
control packet. This is a fixed configured window with rolling replenishment,
not time-based automatic window-size growth.

Reliable control frames use one latest-state entry per type and stream ID.
The existing sent-packet FrameRef stores the control type, stream ID and
monotonic generation. ACK of an obsolete generation cannot remove the latest
value; loss marks only the current value for retransmission. PTO can resend
that same value without declaring the original packet lost. Control frames
share the existing packet slab, CWND, pacing, and socket acceptance accounting.
Control packetization is currently one frame per packet and one control packet
per flush; coalescing/piggybacking and fair scheduling require further work.

## Idle and expiry

The negotiated nonzero minimum idle timeout is floored at three base PTOs.
Authenticated new receives and the first accepted ack-eliciting send after
receiving reset the idle clock. Repeated sends alone cannot keep a dead peer
alive indefinitely. Session.Flush drives the existing loss/PTO timer. Deadline
combines pending ACK, pacing, recovery and idle deadlines; no fixed polling
interval and no implicit keepalive. When socket is blocked, the owner waits
for writable (with idle expiry). Close discards local TX/RX/CRYPTO storage and
keys/packet metadata; caller owns the socket. This is local disposal, not
RFC 9000 CONNECTION_CLOSE closing/draining on the wire.

## Tests

TestSessionFlowAndLifecycleUDP exchanges 1800 bytes through 256-byte stream
and 512-byte connection windows on real UDP sockets, loses a server packet,
checks data/FIN, stream-limit return, RESET and both bidi directions.
TestSessionControlGenerationAndIdle checks stale ACK generation and no
premature advertisement, plus no periodic deadline at quiescence.
TestSessionIdleTimeoutAndCleanup verifies local close releases TX, RX gaps and
CRYPTO. TestSessionControlLossPTOAndStopReading drops a specific MAX_DATA,
recovers it by PTO, and checks STOP_SENDING/RESET_STREAM.
All tests use preset CIDs/path and externally confirmed/discarded handshake
spaces. Test harness calls pump explicitly. These are functional tests, not
network performance or Android power measurements.

## Remaining

Standalone socket readiness loop; handshake confirmation/key discard policy;
CID discovery/demux, anti-amplification and path validation; time-based window
size autotuning; control-frame batching, ACK-of-ACK/ACK-only metadata and loss
history retirement; bounded stream tombstones; on-wire CONNECTION_CLOSE;
async application reads/writes; key updates, ChaCha20, resumption/0-RTT, ECN,
PMTU discovery, persistent congestion detection; interoperability and speed
comparison with native ngtcp2; protocol integration and old dependency removal.

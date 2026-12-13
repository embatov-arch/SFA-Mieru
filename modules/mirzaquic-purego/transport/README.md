# Stage 10: shared transport scheduling core

This stage joins the existing pure-Go components. `recovery.NewControlled`
creates one controller using its existing delivery sampler; `transport.Engine`
owns that recovery object and one `congestion.Pacer`. The recovery ledger
notifies the selected controller inline. There is no second packet queue,
second packet ledger, periodic ticker, worker goroutine or payload copy.
The caller remains the sole connection/event-loop owner.

## Send and receive contract

- The caller prepares protected datagrams (one QUIC packet per UDP datagram),
  associates frame metadata via `Packet.Tag`, and retains the unsent suffix.
- `Send` validates the chosen prefix before IO, applies congestion window and
  batch quantum, and checks the pacing deadline. Pure ACKs bypass the window
  and pacing. Actual datagram size and monotonic send timestamp are recorded.
- `TrySend` commits only its accepted prefix. EAGAIN/partial send never adds
  unsent bytes to flight or advances their packet numbers. A socket accepting
  bytes is not proof of delivery. One batch timestamp is used for all packets.
- `Receive` passes borrowed GRO-split views to the owner's parser. Authenticate
  and validate before calling `Ack`. `Deadline` selects the next pacing/loss/PTO
  deadline; no timer is created here. On socket EAGAIN wait for readiness, not
  repeated immediate calls. The owner chooses when to call these methods.
- PTO probes explicitly bypass CWND and pacing but are still accounted; the
  owner must enforce the probe count and anti-amplification rules. `ProbeScheduled`
  increments backoff once per PTO, not per packet. Key-space discard is not loss.

## Controller feedback

`AckBytes` is removed flight; `DeliveredBytes` includes late ACKs without
subtracting flight a second time. Controller receives per-packet ACK/loss
callbacks and aggregate ACK feedback with the shared delivery-rate sample.
Congestion events exclude PMTU probe loss. Spurious undo is conservative:
only when every outstanding congestion loss has been acknowledged and none
was retired/confirmed in that episode. RTT is sampled on the original ACK;
Reno pacing is refreshed with that sample after its window updates. Loss
iteration and some sample/undo policies are not yet trace-equivalent to C.

## Scope and next work

This is NOT a QUIC connection/client/server. It does not construct packets,
authenticate the peer, generate ACKs, own CRYPTO/STREAM retransmission references,
enforce flow control or amplification, implement path migration, coalescing,
ECN, persistent congestion, key updates or negotiate TLS over UDP. The caller
must supply these policies. `NewUDP` wraps a caller-supplied UDP socket, retaining
existing bind/protect settings; the readiness wait/event loop is still missing.
The existing netbatch receive allocation is unchanged; sharing batch scratch
across connections requires listener/dispatcher integration. No full-throughput
or Android runtime claims are made. No production sing-box dependencies changed.

Tests exercise all controllers with the shared ledger, late ACK and retirement,
partial sends/EAGAIN, invalid prefix, pacing, CWND and explicit PTO, and a real
loopback exchange of eight protected short-header packets and a protected ACK
using test keys (not a TLS handshake). Compare against ngtcp2 after full wire
connection integration, not based on this loopback functional check.

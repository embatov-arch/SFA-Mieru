# Recovery primitives (stage 6)

Source reference: ngtcp2 commit `6a22a4d7a111f6b52391910e40ad3681a09cfb9c`,
`lib/ngtcp2_conn.c` (RTT, PTO and loss timer) and `lib/ngtcp2_rtb.c`
(loss delay and adaptive packet threshold). MIT license: ../wire/NGTCP2-LICENSE.txt.

This is a Go adaptation of the referenced algorithms, not a complete port of
ngtcp2's retransmission buffer or its congestion controller.

- Three packet-number spaces, shared RTT/flight, ACK range validation before
  mutation, packet and time loss thresholds, PTO with exponential backoff,
  discarded spaces, late ACK of lost packets, explicit retirement of lost metadata.
- Loss threshold uses the ngtcp2 expression max(3, min(256, cc-flight / MTU / 2));
  loss delay is max(1ms, 9/8 * max(latest RTT, smoothed RTT)). PMTU probes are
  excluded from congestion loss accounting, not from total flight.
- Single owner. Sent packet records contain metadata and an application-owned
  tag, not payload copies. Events identify the original packet. Caller retains
  the tag until Acked, Retired or Discarded and must not reenter the recovery
  object from callbacks. A Lost event is nonterminal. Commit only after socket
  submission; caller must preserve packet-number/key state across partial sends.
- Durations are monotonic timestamps relative to a connection-local origin.
  ACK delay is already decoded by the caller. PTO expiry schedules probes,
  not retransmission of every outstanding packet.
- The current slice-based packet history is deliberately provisional: no proof
  of equivalent performance under loss or many outstanding packets. It retains
  metadata for lost packets until caller-driven expiry. A connection must
  implement pruning, ACK-only history policy, bounds and shutdown before use.

Not yet implemented: receive ACK tracker and ACK generation policy, ECN validation,
BBR delivery-rate sampling and congestion callbacks, persistent congestion,
full loss recovery of frame chains (including DATAGRAM notification), packet number
skipping, Retry, anti-amplification and path migration. PTO fallback for an
unvalidated client requires connection-level policy. The package does not send
packets or perform a handshake. It is not production-ready or a throughput test.

Local validation: Go 1.23.2, CGO_ENABLED=0, tests three times, vet, Linux/Android
arm64 cross-build. CI uses the existing pinned Go 1.27.4 workflow.

# One QUIC congestion controller per connection

Reference commits:
- ngtcp2 `6a22a4d7a111f6b52391910e40ad3681a09cfb9c`, `lib/ngtcp2_cc.c`: CUBIC/HyStart++, integer cube root, Reno-friendly region, application-limited accounting and loss undo. MIT notice in `../wire/NGTCP2-LICENSE.txt`.
- SagerNet/sing-quic `2c66a5f5ee95`, `hysteria/congestion/brutal.go`: Brutal model (five time slots, 50-packet minimum, ACK ratio floor 0.8, 2x BDP window). Copyright (C) 2022 nekohasekai; GPL-3.0-or-later; see `BRUTAL-LICENSE.txt`.

## Implementation

`Controller` selects exactly one concrete controller, not an ensemble. It
borrows the recovery sampler, and does not allocate a packet ledger or run a
timer. The future connection owns one `Pacer` and invokes the chosen controller
with monotonic timestamps. `PacingConfig` provides interval and batch quantum.
Call `OnTransmit` before adding flight, `OnPacketAcked` for newly acknowledged
tracked packets, `OnPacketLost` after cumulative loss accounting for non-PMTU
packets, `OnCongestion` for congestion events, and `OnFeedback` after processing
the entire ACK and rate sample. Notify confirmed and spurious loss separately;
never treat any single late ACK as proof all loss was spurious. RTT is zero or
negative when unavailable (BBRAck uses -1). Mark CWND limitation at the sender,
not on every ACK. No controller owns payload data.

CUBIC preserves ngtcp2's HyStart++ CSS, integer remainder, and fast convergence.
128-bit intermediates prevent most 64-bit multiplication overflow; extreme
unrepresentable results saturate rather than wrapping. Brutal preserves its
existing rate/window model with integer ACK ratios. Its separate token bucket
is deliberately not copied: common fixed-point interval and batch quantum
replace that scheduler. Burst timing is therefore not identical to sing-quic;
network tests must verify target-rate behavior before migration. No claim that
Brutal is adaptive like BBR: it requires the negotiated target bytes/second.

## Migration boundary

The official alpha.17 sing-box uses `sing-quic` with SagerNet `quic-go`
(commit `65dfae751cb1`), `congestion_meta1` (CUBIC/Reno),
`congestion_meta2` (BBR), and Hysteria's Brutal controller. Naive outbound
uses Cronet with its own native QUIC/BBRv2. Preserve sing-box routing,
TUN/NAT, dialect/protocol framing and standard Go TLS/crypto. The new
controller replaces the corresponding old controller when its protocol
is migrated; do not stack the two. Map legacy configuration names and
profiles explicitly, and preserve HTTP/3, authentication, UDP relay and
connection lifecycle semantics. Do not remove quic-go, Cronet, or the
old CGo transport until each dependent code path has a tested replacement.
After migration audit `go list -deps`, module dependencies and final binary
symbols; remove unused legacy packages from the production build. No changes
to the production build or running server in this stage.

This stage only adds controller algorithms and a common callback API.
Actual recovery-to-controller dispatch, persistent congestion/ECN detection,
path MTU changes and migration, ACK generation, network event loop, and
native-reference trajectory comparisons remain unimplemented or unverified.
The unit tests are synthetic and are not end-to-end throughput evidence.

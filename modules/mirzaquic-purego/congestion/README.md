# ngtcp2 congestion control port, part 1

Reference: ngtcp2 commit `6a22a4d7a111f6b52391910e40ad3681a09cfb9c`.
MIT license: see `../wire/NGTCP2-LICENSE.txt` (copyright ngtcp2 contributors).

* `rate.go`: `lib/ngtcp2_rst.c` — delivery-rate snapshot per packet, global
  packet ID, delivery interval, app-limited marker, and cumulative loss. The
  snapshot is stored in the existing recovery entry; no extra map or queue.
  Rate is bytes/s, not a configured throughput. Invalid samples preserve the
  previous rate. BBR's app-limited marking is explicit, not guessed; upstream
  `ngtcp2_rst_update_app_limited` itself is a TODO.
* `pacing.go`: fixed-point pacing arithmetic from `lib/ngtcp2_cc.c` and
  `lib/ngtcp2_bbr.c`, plus deadline compensation from `lib/ngtcp2_conn.c`.
  Quantum follows the native controller's formulas, not an arbitrary speed cap.
  A single event loop owns the deadline; there are no sleeps or timers here.
* `reno.go`: Reno callbacks from `lib/ngtcp2_cc.c`, including fractional
  remainder, slow start, recovery epoch and persistent congestion callback.

Use monotonic connection-relative nanoseconds. Invoke `Recovery.Sent` only
for successfully sent packets. The rate sampler is wired into recovery for
in-flight packets and late ACKs. Duplicate ACKs do not sample twice; discarded
spaces do not count as losses, and PMTU probe loss is not congestion loss.
The current recovery implementation does not support path migration epochs;
path reset must exclude old-path samples before resetting the sampler.

Reno and the pacer are not yet wired to actual socket sending. BBRv2 state
machine, CUBIC/HyStart++, persistent-congestion detection and ECN,
pacing integration, and native-reference trajectory comparison are
remaining work. This is not a full BBR implementation, QUIC connection, or
network throughput benchmark. Production use is premature.

`filter.go` is the fixed three-sample maximum filter from `lib/ngtcp2_wf.c`,
needed by BBR for bandwidth and ACK-aggregation estimates.

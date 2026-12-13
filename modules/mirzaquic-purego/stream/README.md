# Stage 5: stream ownership, ACK ranges and flow-control accounting

Reference: ngtcp2 commit `6a22a4d7a111f6b52391910e40ad3681a09cfb9c`,
`lib/ngtcp2_strm.c`, `lib/ngtcp2_gaptr.c`, `lib/ngtcp2_rob.c`. The MIT notice
is retained at `../wire/NGTCP2-LICENSE.txt`. This Go implementation follows
those algorithms' contiguous ACK fast path, gap tracking and ordered delivery;
it is not a line-for-line port of the KSL, allocator or stream scheduler.

- TX owns only committed bytes. Application buffers transfer ownership; packet
  recovery stores offsets and can borrow the original unacknowledged bytes.
  The contiguous ACK prefix releases complete blocks. FIN has separate ACK
  state. Abort releases storage but does not restore consumed flow credit.
- RX validates final size and aggregate connection credit before admitting data.
  The consumer borrows contiguous data synchronously. Missing out-of-order data
  is retained once; overlapping and duplicate ranges are not copied again.
- Separate TX/RX connection credit instances track MAX_DATA. Retransmissions
  consume no new credit. RESET_STREAM accounts for its final size.
- Explicit shared payload budget (no built-in cap or rate), independent of
  congestion control. Budget shrinkage blocks new allocations until drained.
  It measures retained payload capacity, not total heap or metadata overhead.
- Single connection owner; no mutex, worker, wakeup or extra application queue.
  Callbacks are synchronous and must not reenter. TX borrowed slices expire
  on ACK/abort. A packet builder must preflight storage and credit before send.

Limitations: standalone primitives only. No stream ID/open-state manager,
MAX_STREAMS, STOP_SENDING scheduling, async app ownership bridge, window
advertisement/autotune, recovery, loss scheduling or connection loop yet.
RX fragments use sorted slices and per-gap allocation; high-fragmentation
metadata accounting, page pooling and bounded reordering policy need review
before exposing this to untrusted network traffic. Budget rejection must be
handled at connection level, not silently ACKed. No network performance claim.

Tests exercise ownership, ACK holes and duplicates, FIN/reset, shared flow
credit, budget exhaustion, reordering/overlap and randomized reference checks.

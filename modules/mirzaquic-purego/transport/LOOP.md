# Readiness loop (stage 14)

The existing Session now has an autonomous owner loop for Linux amd64/arm64
and Android arm64. No quic-go, CGo, second UDP socket, payload queue or new
packet ledger. This is post-handshake integration: the owner must still
establish TLS, validate the peer/path, confirm the handshake and discard keys
before constructing Session, as required in SESSION.md.

## Ownership and kernel waiting

* `NewLoop(socket, session, clock)` borrows the same UDP socket used by
  netbatch. The clock must use the exact monotonic origin used for prior
  handshake and session timestamps. The caller must keep the socket open and
  must not read or write it concurrently. The loop borrows the socket and
  does not take ownership of it.
* `Run(ctx, LoopHooks{...})` runs synchronously on the calling goroutine.
  The caller chooses whether to launch that goroutine. There is no worker
  pool, per-packet goroutine or core affinity policy. A blocking epoll syscall
  can occupy a sleeping OS thread; Go can schedule other goroutines elsewhere.
* One epoll fd, nonblocking eventfd and one-shot monotonic timerfd per Loop.
  Read readiness is level-triggered, one receive batch per turn; remaining
  readable datagrams stay ready. EPOLLOUT is enabled only on EAGAIN/partial
  submission, and send retry waits for writable. ACKs and reliable work use
  the existing Session.Flush, Pacer, Recovery and netbatch.
* All deadlines are computed by the existing Session, with a pending
  application DATAGRAM suffix using the same Pacer. Idle connections with no
  deadline have a disarmed timer and block indefinitely in epoll_wait. Due
  work gets a nonblocking readiness check, not a periodic polling interval.
  Interrupted epoll_wait (EINTR) is restarted without running callbacks.
* Application publishes synchronized state before calling `Wake()`. eventfd
  coalesces notifications without carrying payload. `Work` executes on the
  owner and can prepare reliable/control work. `Datagrams` runs after Flush
  and borrows application-owned data; return only the actual unsent suffix
  state and send result. No new queue; a pending suffix with zero progress and
  no blocking reason is rejected rather than busy-looping. Callbacks must not
  block, reenter the loop or perform concurrent socket IO.
* `Close` requests shutdown; context cancellation has one AfterFunc that
  signals eventfd. Only the owner releases the active session and poller
  descriptors on exit. Closing a never-run loop releases only its own fds.
  A lifetime mutex protects wake/close against descriptor reuse; not used by
  packet processing, send/receive, pacing, timers or epoll_wait. No wire
  CONNECTION_CLOSE yet. Stats are read only before or after Run.

## Verification

`TestLoopUDPApplicationWakeAndDatagrams` uses two real UDP sockets, submits
STREAM/FIN and DATAGRAM work through the owner hooks, injects one EAGAIN into
the existing IO adapter and verifies EPOLLOUT, ACK release and cancellation.
`TestLoopQuiescentNoPolling` checks that the application callback count does
not change during a quiet observation window and no timer is armed/fired;
explicit application wake and close resume/stop the sleeping loop.
`TestLoopIdleTimerAndCloseBeforeRun` tests an actual one-shot idle timer and
ownership of a never-run session. `TestLoopWakeBeforeRun` verifies 100
notifications coalesce to one event. `TestLoopRejectsUnreportedDatagramBacklog`
rejects a callback that reports unsent datagrams but neither progress nor a
blocking reason. `TestLoopAutonomousPTO` simulates loss after socket acceptance
and verifies timer-driven recovery, exactly-once stream delivery and ACK release
without application pumping. No bandwidth or mobile energy measurements yet.

## Remaining

Pre-handshake autonomous connection discovery, handshake confirmation, address
validation/anti-amplification and CID demux; shared poller for multiple sessions
(the current Loop is per already-established connection, three fds per loop);
key updates, ChaCha20, closing/draining on the wire, PMTU, ECN, persistent
congestion, adaptive window sizing, stream/ACK history retirement, asynchronous
application IO and protocol integration. Linux tests exercise the syscalls;
Android cross-compile does not establish runtime syscall compatibility or
battery savings. Do not remove the existing production engine yet.

# Stage 18A: shared confirmed-session readiness

`Loop.Run` uses the same scheduling implementation for one and many confirmed
sessions. `Loop.Join` transfers a not-yet-run confirmed loop with a distinct
borrowed UDP socket and the same monotonic clock origin. Its redundant epoll,
eventfd and timerfd are closed immediately; the session and socket survive.
One owner drives all joined sessions, with one epoll, one eventfd, one timerfd.
Per-session errors retire only that member, unless no member remains. Context
cancellation or owner Close terminates the whole group. `LoopHooks.Closed`
reports member disposal on the owner. The returned wake function targets the
joined session; `Loop.Wake` targets the primary. No polling of idle members.

The heap indexes the existing `Session.Deadline` for finite deadlines only,
with one slot per session. Socket events and coalesced application wakes place
only the affected member on the ready set. No packet data is queued or copied
by this scheduler; existing GSO/GRO, recovery, controller and pacing are intact.

This first substage deliberately retains distinct sockets/netbatch instances
and static membership established before Run. Shared UDP CID demultiplexing,
connection admission/removal while running, shared receive slabs and server
scale measurements are still to be implemented. Handshake is unchanged apart
from sharing the poll/counter helpers; no production sing-box/Android changes.

## Stage 18B: confirmed connections on one UDP socket

`NewSharedLoop` creates a single native batch and readiness group. `Attach`
transfers a confirmed session using that exact batch, before or during Run;
`SharedSession.Close` retires it on the owner and `Wake` targets it. CID length
is fixed for short headers. Duplicate CIDs are rejected; unknown CIDs and
mismatched source addresses are ignored. The routing lookup uses inline CID
metadata, not a copied packet. Each GRO-split datagram is authenticated and
consumed synchronously through the existing receiver and session accounting.
One shared EPOLLOUT interest covers only blocked members. Empty shared loops
sleep in epoll until admission, cancellation or real socket readiness.

This mode deliberately admits only confirmed sessions (no live migration of
existing sockets). The test hands off already-confirmed TLS peers to exercise
real shared UDP routing; production admission of unknown Initial packets on
the shared socket, CID rotation and path migration are not implemented here.
Per-session TX ownership, recovery and congestion state remain independent;
the receive slab and native I/O descriptors are shared. No new payload queue,
per-connection timer or worker. The existing distinct-socket API is retained.

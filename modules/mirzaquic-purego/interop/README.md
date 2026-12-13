# Stage 20A: independent QUIC v1 interoperability gate

The production module has no new dependency. This nested test-only Go module
pins upstream quic-go v0.66.0 and uses a local replacement for MirzaQUIC.
The GitHub Actions interop job is deliberately a separate, required-to-pass
experiment (no continue-on-error). Existing native checks still run separately.

Real IPv4 UDP loopback, TLS 1.3 with verified test certificate, QUIC v1 and
explicit ALPN. MirzaQUIC uses its shared server/client APIs, not test injection.
Each role verifies TLS confirmation, multi-packet unidirectional STREAM+FIN
and DATAGRAM in both directions. No expected-failure masking. Log output
identifies the first failed phase for each role; failure is a compatibility gap
or harness/build error to investigate, not proof of performance.

Baseline uses 1200-byte MirzaQUIC payload, disables outgoing ECN validation and
external PMTU discovery to isolate basic wire behavior. This is not a full
RFC compliance test: Retry, migration, CID lifecycle, graceful close, IPv6,
loss/reorder, ECN/PMTU interoperability and throughput still require coverage.
The external dependency is resolved only on CI (`-mod=mod`); the nested module's
transitive lock file is not yet committed. No VPS builds or tests.

## Stage 20B: paired end-to-end performance baseline

The isolated test module benchmarks homogeneous pairs (Mirza/Mirza and
quic-go/quic-go), one shared UDP socket per endpoint. Both run in one process
on loopback, with GOMAXPROCS 1/2/4, one/four concurrent connections, CUBIC
(Mirza explicit; quic-go default), QUIC v1 and 1200-byte initial MTU, PMTU
probing disabled. Each stream transfers 32 MiB with CRC and FIN verification;
each DATAGRAM trial submits 32768 immutable 1100-byte messages per connection
and counts distinct sequence numbers at the receiver. DATAGRAM results include
missing messages after a fixed 500 ms drain, not a claim of kernel packet loss.
Two independent process trials per combination, with engine order reversed.

Goodput uses the last delivery time, while window_Mbps includes the drain.
CPU seconds, CPU percent (one logical core = 100%), allocations and heap deltas
cover both endpoints plus test harness, excluding setup/handshake. STREAM ends
at received FIN, so later ACK/shutdown work is outside its measurement. Peak RSS
includes setup. GOMAXPROCS limits Go scheduling, not CPU affinity; this is a
hosted-runner loopback baseline, not a WAN or Android power/thermal benchmark.
The quic-go application uses its public per-DATAGRAM API; Mirza uses its public
batch API. This intentionally measures usable end-to-end APIs, not isolated
crypto or identical internal congestion implementations. Socket offload and ECN
behavior can differ between implementations. Failed trials remain failures;
raw logs and CSVs are uploaded regardless of job conclusion.

## Stage 20C: sustained, offered-rate DATAGRAM baseline

The isolated interop module also exercises 100/300/500/700/1000 Mbit/s
of 1100-byte application DATAGRAM payload, five seconds per trial, with
GOMAXPROCS=1/2 and two independent trials per pair/rate (40 total). Both
endpoints are established before measurement; CUBIC, the same socket
buffer requests, one connection, loopback and 1200-byte packet settings
are reused from Stage 20B. A virtual application source schedules sequence
numbers from elapsed monotonic time with a 1 ms wake cadence and a 2 ms
maximum backlog. Missed offer slots are skipped, not retransmitted or
sent as an unlimited catch-up burst. The last partial wake interval may
produce a small source shortfall even on an otherwise idle host.

The report distinguishes target slots, API-accepted messages and unique
messages delivered by the five-second deadline or by the end of the fixed
500 ms drain. The two loss percentages are source shortfall (target minus
submitted / target) and delivery missing (submitted minus received /
submitted); neither alone identifies kernel packet drops. `total_missing_pct`
uses the target denominator. `received_Mbps` normalizes delivered messages
including the drain by the five-second offered window, and `ontime_Mbps`
uses only deliveries during that window. Late API acceptance and callbacks
past the drain boundary are reported separately. No production transport
mechanism is changed, and no loss threshold is hidden behind a test PASS.
CPU and allocation deltas include both endpoints and the test harness,
including drain, but exclude setup and shutdown. quic-go uses its public
copying SendDatagram API while Mirza uses its synchronous batch API.
GOMAXPROCS is not CPU affinity; this remains a loopback test, not a physical
link, WAN impairment simulation or Android battery measurement.

## Stage 20D: recovery metadata lifetime and CPU diagnostics

A receive-only connection no longer appends an unbounded history of pure ACK
packets when no earlier unresolved entry needs their RTT timestamps. Prefix
retirement keeps useful mixed ACK/eliciting samples; packet numbers are still
validated even if no recovery record exists. Confirmed sessions also retire
lost metadata after a three-base-PTO retention window, on existing active
flushes only, leaving reliable retransmission ownership and flight accounting
unchanged. No periodic maintenance timer or new packet storage is introduced.
The original Stage 20C rate matrix remains unchanged; only diagnostic loop
counters (including setup) are logged after owner shutdown. The separate
profile job measures CPU and cumulative allocated space at 100/300/1000
Mbit/s, one and two P. Profile trials are not used as unprofiled benchmark
samples. Any improvement in measured CPU or RSS remains to be demonstrated.

### Stage 20E: hot I/O and timer A/B

The socket remains caller-owned and RawConn.Control retains descriptor lifetime
protection. Prebound callbacks remove per-call escaping captures; no additional
packet queue or payload copy. Earlier armed one-shot timers can service later
requested deadlines by rechecking the authoritative heap; idle disarms normally.
The paired CI job alternates baseline and candidate binaries on one runner for
100/300/500/700/1000 Mbps at GOMAXPROCS 1/2, two repeats. CPU includes both peers
and the generator. The job reports real loss and shortfall, not an arbitrary
performance PASS threshold. Existing functional and paced jobs remain enabled.

### Fixed-rate batch diagnostics
`run-batch-diag.sh` compares the original continuous virtual source with a
source that publishes newly due traffic at 1 ms slot boundaries. Both keep
real-time 2 ms expiry, identical congestion control and receiver accounting.
The final partial slot can contribute a small source shortfall (up to 1 ms
of offered traffic, 0.02% of the five-second interval). No production pacing
policy is changed. Existing socket counters include the short handshake and
shutdown; application batch histograms count the measured source only.
Results distinguish actual accepted application batches, GSO grouping,
GRO, syscall frequency and congestion/pacing rejection. Both variants run
on one runner with GOMAXPROCS=1 and 2, rates 100–1000 Mbps, two repeats.

### Stage 21A: connected dialer socket and TUIC authentication gate
The client loop accepts an existing connected UDP socket (one session, fixed
peer). No new network socket or descriptor duplication; caller retains socket
lifetime and must not reconnect it. UDP sends omit msg_name for the connected
peer and reject mismatched destinations. RX preserves fixed-peer identity.
The existing external QUIC test job also tests the 50-byte TUIC v5 auth command
using both TLS exporters independently, plus a batch of numbered DATAGRAMs and
reverse DATAGRAM delivery. This is not yet a full TUIC server interoperability
or sing-box/TUN/APK integration gate; the native outbound is unchanged.

### Stage 21B1: borrowed TUIC header and payload batch API
`Session.SendDatagramParts` uses the existing packet slab, keys, recovery,
controller, pacing and native batch I/O. Header and payload are appended once
into that slab rather than concatenated into a temporary application buffer.
`tuicwire` provides a caller-buffer header encoder, borrowed parser and
fragment size plan. It does not own application queues or reassembly.
The connected external QUIC gate now checks actual TUIC packet command bytes
against an independent expected layout. This is a prerequisite for the actual
sing-box adapter; the legacy outbound, TUN path and APK are not changed here.

### Stage 21B2: application-owned TUIC batch cursor
`tuicbridge.Batch` packetizes mixed UDP payloads and association IDs into up to
64 borrowed header/payload descriptors per submission to the existing session.
`Cursor` records only the accepted prefix and a frozen fragmentation plan;
zero acceptance leaves it unchanged. The caller retains the original batch,
including any unsent suffix. A path-limit shrink during a fragmented packet
is reported explicitly; the caller can discard that packet without replaying
accepted fragments. No new queue, timer, worker or socket. The connected QUIC
interop test verifies mixed sizes, IPv4/IPv6/domain addresses, empty payloads
and fragmented datagrams. The legacy sing-box adapter is not yet switched.

### Stage 21B3: borrowed application-to-owner handoff
`tuicbridge.BatchWriter` exposes one synchronous borrowed batch submission
from an application producer to the existing owner. It binds once to the
existing `SharedSession.Wake`; the existing `Datagrams` hook drives the cursor.
No extra queue, payload copy, worker, polling or new timer. Concurrent writes
return explicit busy rather than enqueueing. A completion signal is reused.
Cancellation and closure detach the borrowed references before returning,
including any already accepted complete packets and partial fragment status.
The connected external QUIC test now exercises this handoff. This is not yet
wired to the sing-box adapter or TUN; producer ownership and adapter stream
lifetime remain separate integration work.

### Stage 21B4: reusable connected TUIC UDP client core
`tuicbridge.DialConnected` uses the caller's connected UDP socket, the existing
QUIC readiness owner and `BatchWriter`. It exports the TUIC v5 authentication
key and waits for authentication STREAM data and FIN to be acknowledged before
returning a client. This is a transport acknowledgement, not proof of account
acceptance by a full TUIC server. Setup and connection lifetime are separate;
shutdown joins the owner before the caller can close the borrowed socket.
No extra packet queue, payload copy, periodic flush or second network socket.
The external QUIC test exercises this API rather than a hand-built client.
TCP stream adapter, TUIC RX association ownership, sing-box/TUN wiring and
full TUIC server validation remain pending.

### Stage 21C: actual sing-box TUIC replacement
The experimental `with_mirzaquic_purego` overlay replaces the existing TUIC
outbound with the connected Pure Go client. The old native build is unchanged.
TCP uses the existing TX owner and RX gap store in pull mode, with receive
credit raised only on consumption. Standard mutable net.Conn writes copy once;
sing WriteBuffer transfers ownership. UDP uses PacketBatchWriter and the
existing sing-tun batch interfaces, without a second packet queue. RX demux
retains one application-owned payload; headroom and fragment assembly can
require a final copy. The new CI job builds the pinned original server and
replacement client and executes the existing SOCKS and TUN integration fixture.
Android ARM64 outbound compile is not a full APK or an Android runtime test.
This integration does not replace quic-go in other QUIC protocols or in the
original inbound. No existing release workflow or production server changes.

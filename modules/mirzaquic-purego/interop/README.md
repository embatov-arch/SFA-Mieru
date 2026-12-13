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

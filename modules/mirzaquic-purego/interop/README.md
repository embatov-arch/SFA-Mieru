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

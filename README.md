# SFA with Zeptun R1 for Android

The signed ARM64 APK uses the sing-box 1.15.0-alpha.17 with the R1 packet adapters, including TUIC, Hysteria2 and Naive. The custom ngtcp2
transport and its private crypto build have been removed from this variant.
The application ID and signing key stay the same as the previous Android
experiment. Version code 761 updates 760.

The Android VPN service configures routes, DNS, MTU and per-app filters.
Zeptun R1 owns packet processing on a duplicated VPN descriptor. The shared
TCP and UDP buffer exchange comes from R1 revision `67574faf`. The Android
patch adapts the relay to the alpha.17 connection manager and retains the
DoH deadline fix. The startup log includes `shared TCP/UDP 67574faf`.

Use a normal sing-box profile with one TUN inbound in VPN mode. Android
does not supply GSO metadata on this VPN descriptor. The R1 userspace stack
uses address-and-port UDP mappings and drops ICMP. Root auto-redirect,
multiple TUNs and multiqueue are unsupported.

GitHub Actions produces `SFA-Zeptun-R1-67574faf-arm64-v8a.apk` as a build
artifact. See `ci/source-manifest.txt` for the pinned revisions. The shared packetpath installer adds batch handoff for eligible UDP flows,
QUIC receive aggregation and per-datagram handling of encrypted records.
The VPN descriptor still takes individual IP packets. Checks for actual
offload use and performance on device remain necessary.

Hysteria2 and TUIC take the entire ready QUIC DATAGRAM queue on each read.
The producer can immediately fill the previous vector while the reader
processes the current one. The underlying quic-go queue holds up to 128
frames. The per-session channel holds 64 complete messages. Neither queue
has to fill before a read.
Their session and fragment handling stays in sing-quic. The sender can
combine equal-sized short packets already released by the QUIC pacer.
The summary log at shutdown includes `R1_QUIC_RX`. Compare each protocol's
frame count to its read count to see actual grouping. The peak and over16
counters show the largest batch and the number larger than the old cutoff. `queue_drops` counts
frames lost to a full QUIC receive queue. Per-protocol `session_drops`
count complete messages lost to full session queues. These process totals
are separate from socket GSO/GRO and do not measure end-to-end loss.

## Incremental builds

GitHub Actions caches the ARM64 archive, libbox.aar and the signed APK
separately. Native sources and toolchain pins determine the archive.
The shared bridge, DoH patch, Android adapter and native archive determine
libbox. The client revision, packaging scripts, version and public signing
certificate also contribute to the APK key. Signing files stay outside
the artifact and cache paths.

The aar dispatch target checks libbox alone. The apk target verifies the
signed release. The all target requests both verifiers. Missing components
are rebuilt on demand. A verifier edit reuses its compiled input when cached.

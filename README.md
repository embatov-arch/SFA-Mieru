# SFA with Zeptun R1 for Android

The signed ARM64 APK uses the sing-box 1.15.0-alpha.17 with the R1 packet adapters, including TUIC, Hysteria2 and Naive. The custom ngtcp2
transport and its private crypto build have been removed from this variant.
The application ID and signing key stay the same as the previous Android
experiment. Version code 759 updates 758.

The Android VPN service configures routes, DNS, MTU and per-app filters.
Zeptun R1 owns packet processing on a duplicated VPN descriptor. The shared
TCP and UDP buffer exchange comes from R1 revision `51b80754`. The Android
patch adapts the relay to the alpha.17 connection manager and retains the
DoH deadline fix. The startup log includes `shared TCP/UDP 51b80754`.

Use a normal sing-box profile with one TUN inbound in VPN mode. Android
does not supply GSO metadata on this VPN descriptor. The R1 userspace stack
uses address-and-port UDP mappings and drops ICMP. Root auto-redirect,
multiple TUNs and multiqueue are unsupported.

GitHub Actions produces `SFA-Zeptun-R1-51b80754-arm64-v8a.apk` as a build
artifact. See `ci/source-manifest.txt` for the pinned revisions. The shared packetpath installer adds batch handoff for eligible UDP flows,
QUIC receive aggregation and per-datagram handling of encrypted records.
The VPN descriptor still takes individual IP packets. Checks for actual
offload use and performance on device remain necessary.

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

# SFA with Zeptun R1 for Android

The signed ARM64 APK uses the standard sing-box 1.15.0-alpha.17 protocol
implementations, including TUIC, Hysteria2 and Naive. The custom ngtcp2
transport and its private crypto build have been removed from this variant.
The application ID and signing key stay the same as the previous Android
experiment. Version code 757 allows an in-place update from 756.

The Android VPN service configures routes, DNS, MTU and per-app filters.
Zeptun R1 owns packet processing on a duplicated VPN descriptor. The shared
TCP and UDP buffer exchange comes from R1 revision `a09bd80b`. The Android
patch adapts the relay to the alpha.17 connection manager and retains the
DoH deadline fix. The startup log includes `shared TCP/UDP a09bd80b`.

Use a normal sing-box profile with one TUN inbound in VPN mode. Android
does not supply GSO metadata on this VPN descriptor. The R1 userspace stack
uses address-and-port UDP mappings and drops ICMP. Root auto-redirect,
multiple TUNs and multiqueue are unsupported.

GitHub Actions produces `SFA-Zeptun-R1-a09bd80b-arm64-v8a.apk` as a build
artifact. See `ci/source-manifest.txt` for the pinned revisions. Performance
and network changes still need measurement on a device.

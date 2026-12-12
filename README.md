# SFA-Mieru / MirzaQUIC

This repository now builds the official SFA 1.15.0-alpha.17 ARM64 client with an experimental ngtcp2 1.26.0 + BoringSSL TUIC v5 outbound. The old experimental modules are no longer used. The existing app ID and release signing setup are retained. The transport remains a separate module; the stock server is unchanged.

GitHub Actions first builds the Linux baseline and native client and tests SOCKS/TUN, TCP/UDP and half-close in isolated namespaces. The Android job then builds the native dependencies with NDK, produces libbox.aar, signs the ARM64 APK and uploads it as an artifact. No build runs on the production VPS.

See `ci/source-manifest.txt` for source pins. This is an experimental client, not a pure-Go QUIC port. Native TUIC currently supports verified DNS server names, system or explicit CA files, native DATAGRAM relay and BBR/CUBIC/New Reno; unsupported configuration options are rejected, not silently ignored. Android device interoperability, power consumption, and Wi-Fi/mobile network migration still require verification. Other protocols still use their original transports.

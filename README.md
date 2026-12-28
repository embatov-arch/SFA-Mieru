# SFA MirzaQUIC + Zeptun R1

Experimental Android ARM64 client based on SFA 1.15.0-alpha.17. The release keeps
the MirzaQUIC application ID and signing credentials. GitHub Actions builds and
signs the APK. Download the ARM64 artifact from the branch workflow.

Use an ordinary sing-box profile with one TUN inbound in Android VPN mode.
Android configures routes, DNS, MTU and per-app filters. Zeptun R1 reads the
duplicated VPN descriptor and forwards flows to the sing-box router. The startup
log contains `Zeptun R1 active on` with the interface name and MTU. No separate
native installation or lab configuration is needed.

This variant uses the R1 userspace stack even for profiles with a legacy stack
setting. It uses address-and-port UDP mappings, drops ICMP and defaults to MTU
1500 when omitted. Root auto-redirect, multiple TUNs and multiqueue are unsupported.
The Android build retains the MirzaQUIC ngtcp2 TUIC overlay and the SFA Naive
outbound build tag. Network changes notify R1. Reconnection, performance and
battery use still require device testing.

Source revisions are pinned in `ci/source-manifest.txt`. The R1 checkout supplies
the native patch, socket bridge, router and DoH fix. The Android adaptation is
in `ci/r1-android.patch` and `modules/zeptun/mobile.go`. The NDK and Zig produce
a static ARM64 archive linked into libbox. The workflow checks the archive
exports, final AAR and APK contents, architecture and APK signature.

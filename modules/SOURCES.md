# Imported source revisions

- sing-tun: https://github.com/embatov-arch/sing-tun.git at 35ef4670772ddd57b5a2db01c28d003805b5ddc8 (successful Alpha17 TUN CI #48413253963)
- sing-quic: https://github.com/embatov-arch/sing-quic-refactor.git at fbc6355d4000b3023a1b7f3bdadb2f62309cfe20 (Batch V3)
- sing-box core: SagerNet/sing-box at fcb5e9cd7eff1c0db45843c2e446783df2f7683e
- Android UI: SagerNet/sing-box-for-android at c9ca21f80d058662ad023b7c4d5997cc621d8a5d

The imported trees retain their upstream license and source files. The Android workflow uses local Go module replacements, not the original experimental GitHub repositories.

- quic-go: https://github.com/SagerNet/quic-go at 65dfae751cb1479acf32bfdcb1d87af4bdf0a398; local patches: batch receive; borrow the decrypted DATAGRAM payload synchronously during parsing; make one independent copy only on receive queue admission. No packet-pool lifetime changes.

- Local TX patch: select DATAGRAM frames for the existing packet packer under one send-queue lock; keep the 32-entry limit and propagate the existing sender wakeup when multiple slots are freed.

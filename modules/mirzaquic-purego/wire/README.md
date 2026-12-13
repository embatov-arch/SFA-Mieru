# Stage 2: QUIC wire and AES packet protection

Reference: ngtcp2/ngtcp2 at 6a22a4d7a111f6b52391910e40ad3681a09cfb9c
(`lib/ngtcp2_conv.c`, `lib/ngtcp2_pkt.c`, `crypto/shared.c`). RFC 9000 and
RFC 9001 Appendix A.1/A.3 define the interoperability vectors. ngtcp2's MIT
license is retained alongside this code. Go standard-library AES/GCM and HMAC
are used instead of porting cryptographic primitives.

- Bounds-checked variable integers and truncated packet number reconstruction.
- QUIC v1 long and short headers; coalesced packet bounds; Retry/VN parsing only.
- Initial secrets, AES-128-GCM and AES-256-GCM key derivation; in-place header
  and payload protection. Packet buffers and key scratch are owned by the event
  loop. Seal requires caller-provided capacity, avoiding implicit reallocations.
- Tests: exact RFC server Initial vector, tamper rejection, packet-number and
  integer boundaries, header and payload round trips, fuzz entry point.

Not a QUIC connection. No TLS handshake, ChaCha20-Poly1305, QUIC v2, Retry
integrity verification, VN processing, key update, key usage limits, duplicate
packet protection, reserved/fixed bit policy, frame processing or recovery yet.
Connection state must enforce nonce uniqueness, authenticated header policy,
key limits and all other RFC invariants before network use. Do not deploy this
module as a transport. The local microbenchmark measures only in-place packet
protection, not network throughput. Full interoperability/performance tests
require the subsequent connection and recovery implementations.

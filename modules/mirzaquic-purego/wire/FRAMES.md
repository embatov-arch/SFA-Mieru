# QUIC v1 frame codec (stage 3)

Source reference: ngtcp2 commit `6a22a4d7a111f6b52391910e40ad3681a09cfb9c`,
`lib/ngtcp2_pkt.c` (frame decoding, ACK validation), RFC 9000 section 19
and RFC 9221 section 4. MIT notice is in NGTCP2-LICENSE.txt.

This is a Go translation of frame representations and parsing rules, not a
connection implementation. Frames alias the decrypted packet; the caller must
consume them or transfer ownership of the packet buffer before reuse. ACK range
iteration keeps encoded ranges in the packet, with no separate allocation.
AppendFrame writes into the caller's packet buffer; payload is copied into the
output packet once. Padding requires sufficient capacity; other appends can grow
if the caller does not reserve capacity. STREAM/DATAGRAM without a length must be
last. Frame types not implemented return ErrUnsupported; the future connection
layer must handle this as appropriate for the negotiated protocol.

Tests cover base frame types, ACK/ECN range validation, truncation, offset and
stream-limit bounds, aliasing, zero allocations with preallocated buffers and
fuzz decoding. No network performance claim is made by this codec.

Still required: CRYPTO reassembly, transport parameters, TLS QUIC events,
key lifecycle (including ChaCha20 and key update), connection state, flow control,
ACK scheduling, loss recovery, congestion control, pacing, interoperability.

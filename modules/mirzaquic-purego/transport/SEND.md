# Packetization and reliable-frame scheduling (stage 12)

The existing Engine, Receiver, Recovery, Controller, Pacer, netbatch and
stream.TX are the only implementations used by Sender. No quic-go or CGo.
This is a single-owner, manually driven connection component, not yet a
standalone client/server or a complete ngtcp2 port.

## Ownership and scheduling

* RegisterStream attaches an existing TX, with its shared flow credit and
  budget. TX.Commit reserves flow credit and takes ownership before socket
  submission; the fresh-send cursor advances only for the accepted prefix.
  The application must not modify retained bytes until release. This reuses
  TX as both admission storage and retransmission storage, rather than adding
  a second payload queue. Caller owns stream opening and negotiated limits.
* EmitCrypto copies a borrowed TLS event once into TX storage, sharing the
  configured crypto budget across spaces. No extra TLS flight queue. Sender
  binds the existing TLS driver/Receiver and uses its write keys. Initial
  key derivation and CID selection are supplied by the connection owner.
* Recovery.Packet.Frame carries one compact reliable frame reference (kind,
  stream ID, offset, length, FIN). Loss queues only offset ranges; late ACKs
  remove acknowledged data through TX, including after retransmission. The
  same original bytes remain available until ACK/abort. One frame reference
  per packet; no second sent-packet registry.
* Flush schedules due ACKs, CRYPTO by encryption space, then STREAM round
  robin, one source per batch. Retransmission ranges precede fresh data for
  that source. ACK tokens and fresh/retry cursors commit only for the prefix
  accepted by socket IO. ACK-only and data frames currently use separate
  packets. Fixed four-byte packet numbers; no key phase change yet.
* Uses one reusable ciphertext slab (64 slots of configured MTU), and an ACK
  encoding scratch buffer; STREAM/CRYPTO encode directly into the packet
  slot, not a second plaintext staging buffer. It checks the existing CWND,
  pacing deadline and send quantum before encryption. Unaccepted scratch is
  rebuilt on the next flush, using only packet numbers not sent by the socket.
  Packet budget includes actual CID/header/varint and AEAD overhead.
* SendDatagrams borrows the caller's payloads and returns the accepted prefix;
  it retains no unreliable data. Loss of a DATAGRAM produces no retry. Probe
  uses one oldest outstanding reliable frame where possible, or PING; PTO
  does not declare the original lost. Up to two probes are allowed by QUIC,
  but this scheduler currently emits one per expiry.
* Sender.Notify must receive the existing recovery callbacks (through
  Receiver.Receive/Datagram or directly). No callback reentry. Discard
  frees Initial/Handshake CRYPTO buffers; the caller owns the discard policy.

Source design references: ngtcp2 1.26.0 commit
`6a22a4d7a111f6b52391910e40ad3681a09cfb9c`, lib/ngtcp2_strm.c
(`ngtcp2_strm_ack_data`, `ngtcp2_strm_streamfrq_pop`), lib/ngtcp2_rtb.c
(frame reclamation on loss, PTO and ACK), lib/ngtcp2_conn.c (packet assembly
and pacing). MIT notice in ../wire/NGTCP2-LICENSE.txt. This is a staged Go
integration of the previously ported mechanisms, not a literal translation
of every ngtcp2 connection/packet scheduling path.

## Tests

TestAutomaticSenderTLSUDP drives two real loopback UDP sockets with a verified
TLS certificate and preconfigured CIDs, no manual CRYPTO/frame construction.
It injects a dropped STREAM packet and a dropped DATAGRAM, verifies byte-exact
recovery of STREAM+FIN, exactly one release of its original buffer and no
replay of DATAGRAM. TestSenderPartialPTOAndLateACK verifies partial acceptance,
EAGAIN, retransmission probe without declaring original lost, release on ACK.
TestSenderRetryRangeAndLateOriginal verifies loss scheduling and late ACK
filtering. These tests are functional, not network throughput benchmarks.

## Remaining integration and limitations

Caller still drives the pump and validates the peer path. CID discovery,
server demultiplexing, anti-amplification, handshake confirmation/key discard,
peer flow parameters, automatic window updates, stream ID and lifecycle
management, STOP_SENDING/RESET_STREAM/control retransmission, closing and idle
policy, automatic socket wakeup and expiry scheduling are not implemented
here. ACK-of-ACK retirement and ACK-only metadata retention remain from
stage 11; padded Initial ACKs consume flight. No PTO fallback for an
unvalidated no-flight connection. No Retry/VN, key update, 0-RTT/resumption,
ChaCha20, ECN validation, persistent congestion detection, interoperability or
performance parity claims. No production integration with sing-box yet.

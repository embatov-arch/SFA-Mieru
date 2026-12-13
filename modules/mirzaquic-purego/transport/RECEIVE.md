# Authenticated receive path (stage 11)

This stage joins the existing `wire`, `handshake`, `recovery`, `congestion`,
`stream` and `netbatch` components. It does not replace sing-box yet.

## Source mapping

Pinned ngtcp2 v1.26.0 commit `6a22a4d7a111f6b52391910e40ad3681a09cfb9c`:
`lib/ngtcp2_acktr.c` (`ngtcp2_acktr_add`, `ngtcp2_acktr_create_ack_frame`,
`ngtcp2_acktr_commit_ack`, `ngtcp2_acktr_require_active_ack`), and the QUIC v1
receive and ACK policy of `lib/ngtcp2_conn.c`. The Go range implementation
follows the same merge/descending-ACK concepts, not a byte-for-byte KSL port.
Copyright ngtcp2 contributors; MIT notice in `../wire/NGTCP2-LICENSE.txt`.

## Ownership

* `Receiver` borrows buffers from the existing batch socket, decrypts in place,
  reconstructs the packet number, rejects duplicates, parses frames once and
  dispatches them synchronously. It handles ACK through the existing `Engine`
  and CRYPTO through the existing bound TLS driver. No extra receive queue,
  goroutine, mutex or sent-packet ledger.
* `AckTracker` is a receive-side range set, not a second sent-packet ledger. It
  doubles as duplicate detection. Three independent number spaces, bounded
  number of disjoint ranges supplied by the caller, delayed ACK and immediate
  ACK for gaps or two ack-eliciting packets. Retired ranges impose a floor;
  packets forgotten below it cannot be processed again. This policy may drop
  very old unseen packets, which reliable streams can recover with a new PN.
* `AppendACK` encodes a descending prefix fitting a caller-provided frame
  budget. `AckToken` is committed only after socket acceptance; a stale token
  cannot cancel ACKs for newer ack-eliciting packets. ACK-only packets do not
  elicit a new ACK. `Deadline` joins receive ACK and existing engine deadlines.
* The caller owns source-path validation, packet-number/nonce discipline,
  stream-ID checks and lifecycle, flow-control policy, CRYPTO retransmission
  ownership and outbound packet assembly. Callbacks cannot reenter the engine.
  Any authenticated syntax or handler error is terminal for the receiver.

## Tests

`TestPacketizedTLSAndACKUDP` drives two loopback UDP sockets using real TLS 1.3
and verified test certificate, actual Initial/Handshake/Application keys,
CRYPTO frames, application STREAM and DATAGRAM and generated ACKs. It uses a
manual test-only packet builder, preconfigured CIDs, explicit source checks
and manually driven handshake steps; it is not an autonomous QUIC client/server.
`TestReceiveAuthDuplicateAndLevel` exercises corrupted packets, wrong CID,
replays, coalesced packets, wrong encryption-level frames and terminal errors.
`TestReceiveAck*` checks scheduling, bounded range eviction, randomized merging,
frame budget and commit tokens. Benchmark is an in-memory ACK tracker only.

## Remaining integration

Production packet builder (no test plaintext staging), automatic handshake
scheduling and CRYPTO/STREAM retransmission, ACK-of-ACK range retirement and
sent ACK-only metadata retention, receive credit/window updates, stream-ID
management, server demultiplexing, anti-amplification and path validation,
Retry/VN, 0-RTT/resumption, key updates/ChaCha20, ECN validation and persistent
congestion, close/drain, idle timer and event loop. Current receiver ignores
unauthenticated packets/unknown keys; it does not buffer undecryptable packets
for later key installation. Current application frame legality is partial;
negotiated limits and complete RFC state validation belong to the connection.
No external interoperability or throughput claims yet.

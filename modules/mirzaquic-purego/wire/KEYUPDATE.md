# QUIC v1 packet protection and key updates (stage 16)

Sources: RFC 9001 sections 5.4.4, 6, A.5; ngtcp2 1.26.0 crypto/shared.c
(pinned at 6a22a4d7a111f6b52391910e40ad3681a09cfb9c).

- AES-128/256-GCM continue to use Go crypto/aes and crypto/cipher.
- ChaCha20-Poly1305 and its separate header-protection operation use
  golang.org/x/crypto/chacha20poly1305 and chacha20. No custom cipher.
  The module pin and checksums match official sing-box alpha.17
  (fcb5e9cd7eff1c0db45843c2e446783df2f7683e): x/crypto v0.59.0,
  x/sys v0.50.0. Minimum Go is now 1.26; CI uses Go 1.27.4.
- TLS selects the suite normally. QUIC Initial always uses AES-128-GCM.
- KeyPhases owns the application read/current/next/previous and write keys;
  header protection stays unchanged across updates. No second packet ledger.
  A changed phase promotes keys only after successful AEAD authentication.
  The next read generation is cached, so a failed packet does not repeatedly
  derive it. Late previous-generation packets can be authenticated until the
  previous key's three-PTO deadline; an older packet cannot reverse a phase.
- Peer-initiated changes rotate write keys before the response ACK. A local
  request is owner-only and requires confirmed handshake and an ACK in the
  current sending generation; subsequent requests wait three PTOs after the
  preceding confirmation. Packet numbers are not reset. No TLS KeyUpdate.
- The existing receiver calls AckReceived only after recovery validates ACKs;
  sender calls AckSent only after socket acceptance. Acknowledgment under the
  old peer generation does not confirm a new sending generation.
- AES counts each encryption, including unsent preparations, and fails closed
  at 2^23 per key. Session attempts to update with one batch of allowance left;
  if waiting for ACK it can use remaining allowance, not exceed it. Receiver
  counts failed AEAD authentications across key generations and spaces, with
  suite-dependent RFC integrity limits. This is not a speed limit.
- Previous key expiry uses the existing Session.Deadline/epoll/timerfd, with
  no periodic timer or extra goroutine.

Checks: RFC A.5 byte-for-byte, all three suites, generation transitions,
reordering and expired-key rejection, simultaneous update, forbidden rapid
update, failed authentication, AES usage-limit boundary; STREAM over UDP
through two successive key updates, including real TLS ChaCha20 negotiation
with AES CPU acceleration disabled. CI runs both normal and ChaCha20 paths.

Local development environment has Go 1.23.2 and no module proxy access.
Offline tests/builds used a scratch modfile pointing to the x/crypto/x/sys
sources bundled with that Go distribution. Those scratch dependencies are
not included in this commit. Exact pinned dependency build/test is a CI gate.

Limitations: no formal constant-time audit, no proof of memory zeroization by
Go runtime, no wire CONNECTION_CLOSE/stateless-reset handling yet; fatal key
errors dispose of the local session. Full ngtcp2 interop, 0-RTT/resumption,
PMTU/ECN, shared multi-session server and load benchmarks remain outstanding.

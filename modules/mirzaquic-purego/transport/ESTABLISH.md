# Standalone single-peer QUIC v1 establishment (stage 15)

`Establish(ctx, socket, peer, settings, clock)` drives TLS and packet recovery
using the existing netbatch, Engine, Sender, Receiver and TLS Driver. An
unconnected caller-owned UDP socket is required. A valid peer AddrPort selects
client mode, an invalid one selects server mode. A server accepts one connection,
not an internet-facing listener. The caller supplies TLS configuration, MTU,
congestion policy, transport parameters (excluding connection identifiers),
receive/send budgets, and an explicit handshake timeout. Client certificates
are verified by Go TLS; InsecureSkipVerify is rejected. The clock must be
monotonic and shared with the subsequent loop.

## Connection identifiers and validation

The client generates independent 12-byte original destination and source CIDs;
the server generates its own 12-byte source CID. Initial keys are derived from
the client's original DCID using the existing wire package. On the first server
Initial, the client binds its SCID before CRYPTO delivery; TLS transport
parameters subsequently authenticate that binding, including original DCID.
Initial AEAD keys are publicly derivable, and therefore Initial AEAD alone is
NOT peer identity or proof of address ownership. The single-peer server admits
only a >=1200-byte v1 Initial with a valid protected header and CRYPTO, no token,
and an original DCID >=8 bytes. The admission path opens a scratch copy of the
first candidate before allocating connection state; the established hot path
has no added copy. Long-header source CID and UDP source address are checked
while establishing. The connection is fixed-path; migration is not supported.

Server address validation occurs on successful Handshake-packet AEAD using
TLS-derived keys. Before that, the same Engine accounts for all actually accepted
UDP bytes, including ACK-only packets and PTO probes, and gates the complete
prepared prefix at three times received UDP bytes (RFC 9000 section 8.1).
AmplificationBlocked is not EAGAIN: wait for input or handshake timeout, not
EPOLLOUT. A server remains vulnerable to single-session admission denial of
service; do not expose this accept mode as a production listener.

## Handshake and handoff

The existing Sender generates Initial/Handshake CRYPTO and ACKs; PTO uses
retained CRYPTO offsets. The client also uses the existing Recovery fallback
PTO for the no-in-flight pre-confirmation case. Client discards Initial after
its first accepted Handshake packet, server after receiving a valid Handshake
packet. Server confirms after TLS completion and queues reliable HANDSHAKE_DONE
in the existing control-frame map; client confirms only on receiving it. Each
side discards the obsolete Handshake space, key references and CRYPTO buffers.
The server submits HANDSHAKE_DONE before returning; the caller must run the
returned Loop to retransmit it if lost. Duplicate HANDSHAKE_DONE is accepted
by the client Session. This design follows RFC 9000 sections 8.1 and 17.2
and RFC 9001 sections 4.1.1, 4.1.2 and 4.9 for QUIC handshake and key-discard policy (TLS completion
and confirmation are distinct).

The handshake and post-handshake loop use the same UDP Batch and the same epoll,
eventfd, timerfd descriptors; no second active poller, send queue or goroutine.
Establish returns the existing Loop with Session attached and metadata, not a
wrapper around another transport. Start `loop.Run(ctx, hooks)` on the owner for
application transfers. Close of a never-run established loop disposes its
Session; the UDP socket remains caller-owned. On cancellation/error the
handshake releases CRYPTO and packet metadata and closes readiness descriptors.

## Tests

- Real UDP, random unrelated CIDs, verified certificate and ALPN, confirmation,
  discarded obsolete packet spaces/keys, STREAM after the handoff.
- UDP relay drops first client Initial and first server HANDSHAKE_DONE; recovery
  completes automatically with PTO and transfers STREAM.
- Direct Engine test of the anti-amplification budget, including PTO bypass of
  CWND but NOT of anti-amplification.
- Malformed and PING-only Initial rejection, timeout/cancellation, wrong
  certificate name failure and cleanup. Tests repeated 20 times locally.

## Not yet complete

No Retry/token validation, version negotiation, stateless reset, CID rotation or
multi-peer dispatch. A single-peer unconnected socket is required; the server
only admits a first Initial containing CRYPTO. Application frames arriving
before HANDSHAKE_DONE (or in the same datagram before promotion) are not supported.
No on-wire CONNECTION_CLOSE on failure, key update, ChaCha20, 0-RTT, PMTU, ECN,
production admission protection or full interop. The initial peer CID selection
can be disrupted by spoofed Initials, which TLS will reject rather than silently
trust. No equivalence to native ngtcp2 or bandwidth/battery measurements. Keep
production sing-box and its QUIC dependencies unchanged until compatibility and
performance are validated. Android build is cross-compilation, not device test.

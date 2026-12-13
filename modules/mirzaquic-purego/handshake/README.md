# TLS / CRYPTO stage

Uses Go crypto/tls.QUICConn (TLS 1.3, normal certificate verification, ALPN)
with the existing wire AES packet protection. QUIC parameter layout and
validation follow RFC 9000 section 18 and RFC 9221. Packet layer must supply
observed connection IDs independently and derive Initial keys from the DCID.

One event-loop owner, no mutex or independent TLS send queue. EmitCrypto
borrows bytes only until return: the connection's retransmission owner must
retain them. CryptoRX forwards in-order fragments synchronously and retains
only out-of-order missing data; its window is caller-selected. This is a
handshake-only reassembler, not a bulk STREAM queue. Sparse-fragment resource
accounting must be integrated before accepting untrusted network traffic.

Limitations: AES suites only; a negotiated ChaCha20 suite fails explicitly.
No resumption, 0-RTT, key updates, Retry packet integrity verification, or
packet-number-space retirement. Packet-level encryption transitions,
retransmission, flow control, timers and handshake confirmation are not yet
implemented. Driver is not a network endpoint. TLS handshake tests exchange
CRYPTO bytes directly, with reordering and duplication, and verify application
keys by packet encryption/decryption in both directions. No throughput claim.

# Stage 17A: authenticated path payload discovery

* EstablishSettings.MTU is the configured outgoing ceiling. The handshake starts at a 1200-byte UDP payload. The peer's max_udp_payload_size clamps the ceiling.
* Established sessions with a ceiling above 1200 may send one padded 1-RTT PING probe after ACK of ordinary traffic. The same Engine, recovery packet ledger, congestion controller and pacer own the send and ACK/loss events. A matching authenticated ACK alone raises the payload size.
* Linux sockets used for discovery enable PMTUDISC_PROBE (no IP fragmentation). EMSGSIZE on a discovery probe reduces the search ceiling; repeated loss reduces it after three attempts. Ordinary EMSGSIZE or repeated PTO at an elevated payload causes a conservative fallback to 1200 for the remainder of this connection.
* Packetization and the current congestion algorithm update in place. No additional payload queue, socket, goroutine, periodic timer or keepalive is created.
* PathPayload exposes the outgoing UDP payload limit (not application data capacity). Application DATAGRAMs are not retransmitted or silently resized. A caller must handle an oversized DATAGRAM after a fallback.

This is incremental RFC 9000 section 14 / RFC 8899 work, not a complete DPLPMTUD implementation. Periodic revalidation, migration-specific state, validated ICMP PTB processing and ECN are not implemented here. Real reduced-MTU network tests are still required.

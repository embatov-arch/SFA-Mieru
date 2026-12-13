# Stage 17B: ECN groundwork on the validated single path

Native Linux/Android UDP receives IP_TOS/IPV6_TCLASS ancillary data and preserves
ECN through GRO splitting. GSO groups only same-size, same-peer, same-ECN packets;
ECN and UDP_SEGMENT share the existing reusable ancillary buffer. ACK counters
are stored in the existing packet-number-space tracker, counted after packet
authentication/duplicate detection and included in the ACK frame budget.

Reno and CUBIC may mark ordinary application packets ECT(0). The accepted prefix
of the existing recovery ledger records marking. Validation checks cumulative
ACK_ECN counters; missing/invalid feedback or loss of the initial test disables
marking without closing the connection. A validated CE calls the existing
congestion event, without fabricating a loss or retransmission. BBR2 and Brutal
remain Not-ECT on transmit until their ECN-specific responses are implemented.
Receive-side ACK_ECN works independently of outgoing markings. No additional
payload queue, goroutine, periodic timer or socket is introduced.

This is incremental RFC 9000 section 13.4 integration, not a complete ECN port.
Migration, full validation timeout/retesting policy, dedicated BBR2/Brutal CE
handling and real network CE marking tests remain open. No live VPN changes.

# BBRv2 controller port

Source: ngtcp2 commit `6a22a4d7a111f6b52391910e40ad3681a09cfb9c`,
`lib/ngtcp2_bbr.c`, `lib/ngtcp2_bbr.h`, `lib/ngtcp2_pcg.c`.
The MIT notice for ngtcp2 is in `../wire/NGTCP2-LICENSE.txt`.
PCG uses the MIT option; see `PCG-LICENSE.txt`.

This stage ports the BBRv2 state machine, gains, round counting, bandwidth
and inflight bounds, ACK aggregation, probe scheduling, RTT probing,
quantization, loss recovery callbacks, and spurious-loss undo. It uses the
existing Sampler, MaxFilter and Pacing types; no second payload queue.
The controller has one owner and is not independently concurrency safe.

Connection integration contract:
- Call OnTransmit before adding a new send batch to flight. Set Flight
  from the existing recovery ledger, not another queue.
- Call OnPacketLost after Sampler.OnLost for congestion-relevant packets;
  call OnCongestion once per congestion event. PMTU/skip losses are excluded.
- OnACK follows the sampler's EndACK and all packet loss notifications.
  BBRAck.BytesDelivered includes late ACKs; PacketDelivered is the latest
  acknowledged packet's send-time snapshot. RTT and LargestSent use -1
  when absent. SampleLost/SampleInFlight are rate-sample metadata, not
  the current connection flight. The caller must supply these inputs.
- Mark CWNDLimited when the sender cannot send because of CWND. The
  controller clears it at a round boundary. The connection must invoke
  persistent/spurious congestion events only when recovery establishes them.
- The socket loop uses Pacing.Interval/Quantum and Pacer, and enforces CWND.
  Quantum is a batch budget, not a connection throughput ceiling.
- Use monotonic connection-relative timestamps, a valid UDP payload size,
  and a seeded PRNG. A connection/path reset must also reset the shared
  recovery and sampler state.

The controller is not wired into a running QUIC connection yet. Synthetic
unit tests exercise the phases, probe timers, pacing arithmetic, short-term
bounds, loss undo, and PCG recurrence. These are not differential traces
against C or throughput measurements. A native-vs-Go trace harness is still
required. CUBIC, ECN and full persistent congestion detection remain pending.

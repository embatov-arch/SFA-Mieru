/* Steer patch: switch the congestion controller of an established
   connection.  hysteria2 learns the server's receive limit only from the
   authentication response, i.e. after the handshake, and then either
   lowers the Brutal target (min(client, server)) or falls back to BBR
   (server rate 0 or "auto"), exactly as the reference client does. */
int ngtcp2_conn_set_cc_brutal(ngtcp2_conn *conn, uint64_t bps,
                              ngtcp2_tstamp ts) {
  if (bps) {
    if (conn->cc_algo == NGTCP2_CC_ALGO_BRUTAL) {
      ngtcp2_cc_brutal_set_rate(&conn->brutal, &conn->cstat, bps);
      return 0;
    }
    ngtcp2_cc_brutal_init(&conn->brutal, &conn->log, &conn->cstat, bps);
    conn->cc_algo = NGTCP2_CC_ALGO_BRUTAL;
    return 0;
  }

  if (conn->cc_algo == NGTCP2_CC_ALGO_BBR) {
    return 0;
  }

  ngtcp2_cc_bbr_init(&conn->bbr, &conn->log, &conn->cstat, &conn->rst, ts,
                     &conn->pcg);
  conn->cc_algo = NGTCP2_CC_ALGO_BBR;

  return 0;
}

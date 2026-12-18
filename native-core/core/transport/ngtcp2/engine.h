#ifndef MQ_ENGINE_H
#define MQ_ENGINE_H
#include <stdint.h>
#include <stddef.h>
#include "hy2wire.h"
typedef struct mq_engine mq_engine;
/* Listener-owned UDP I/O. A server session never creates a second socket.
 * Call all operations for a session from its single event-loop owner.
 * Feed decoded QUIC packets; obfuscation belongs to the listener. */
typedef struct mq_server_tls mq_server_tls;
typedef struct mq_server_listener mq_server_listener;
typedef struct {
    uint64_t idle, keep, stream, connection, streams;
    uint16_t packet;
    int fixed,profile;
} mq_options;
int mq_configure(mq_server_listener *, mq_options);

typedef struct mq_server_slot mq_server_slot;
/* Borrow fd; caller owns its lifetime. Session pointers are valid only until
 * next Step, and all calls are serialized by the listener's owner. */
mq_server_listener *mq_server_listener_new(int fd,const char *cert,const char *key,size_t max_sessions,size_t session_budget);
int mq_server_listener_obfs(mq_server_listener *,const char *password,int gecko,unsigned minp,unsigned maxp);
void mq_server_listener_free(mq_server_listener *);
int mq_server_listener_set_certificate(
    mq_server_listener *, uintptr_t);
int mq_server_install_cert(void *,
    const uint8_t *, size_t,
    const uint8_t *, size_t);

void mq_server_listener_set_realm(
    mq_server_listener *, uintptr_t);


int mq_server_listener_step(mq_server_listener *);
int mq_server_listener_wait(mq_server_listener *,int *want_write);
mq_server_slot *mq_server_listener_first(mq_server_listener *);
mq_server_slot *mq_server_listener_next(mq_server_slot *);
mq_engine *mq_server_slot_engine(mq_server_slot *);
uint64_t mq_server_slot_id(mq_server_slot *);
void mq_server_slot_drop(mq_server_slot *);
struct mq_server_addr {uint8_t ip[16];uint16_t port;uint8_t family;uint32_t scope;};
mq_server_tls *mq_server_tls_new(const char *cert,const char *key);
void mq_server_tls_free(mq_server_tls *);
mq_engine *mq_server_accept(mq_server_tls *,const struct mq_server_addr *local,
    const struct mq_server_addr *peer,const uint8_t *initial,size_t len,size_t memory_budget);
int mq_server_matches(mq_engine *,const uint8_t *packet,size_t len);
int mq_server_input(mq_engine *,const struct mq_server_addr *peer,const uint8_t *,size_t);
int mq_server_tick(mq_engine *);
int mq_server_packet(mq_engine *,uint8_t *,size_t);
/* Auth decision is supplied by the existing panel user registry; no default
 * credentials. Password is cleared when the owner sends its decision. */
int mq_server_auth_request(mq_engine *,char *,size_t);
uint64_t mq_server_brutal_rate(mq_engine *);
int mq_server_authenticated(mq_engine *);
int mq_server_peer(mq_engine *,struct mq_server_addr *);
int mq_server_auth_reply(mq_engine *,int allow,int udp,uint64_t tx_bps,uint64_t rx_bps,int ignore_client);
int64_t mq_server_next_stream(mq_engine *);
int mq_server_tcp_request(mq_engine *,int64_t,struct hy2_tcp_request_stream *,struct hy2_tcp_req *);
mq_engine *mq_new(int fd, const char *ca, const char *host, const char *alpn, int cc);
mq_engine *mq_new_with_salamander(int fd,const char *ca,const char *host,const char *alpn,int cc,const char *password);
mq_engine *mq_new_with_obfs(int fd,const char *ca,const char *host,const char *alpn,int cc,const char *password,int gecko,unsigned minp,unsigned maxp);
mq_engine *mq_new_with_mode(int fd,const char *ca,const char *host,const char *alpn,int cc,const char *password,int gecko,unsigned minp,unsigned maxp,int http3);
mq_engine *mq_new_tls(int fd,const char *ca,const char *host,const char *alpn,int cc,const char *password,int gecko,unsigned minp,unsigned maxp,int http3,int insecure,int browser,mq_options opts);
mq_engine *mq_new_tls_ech(int fd,const char *ca,const char *host,const char *alpn,int cc,const char *password,int gecko,unsigned minp,unsigned maxp,int http3,int insecure,int browser,mq_options opts,const uint8_t *ech,size_t ech_len);
int mq_peer_cert_count(void *ssl);
const uint8_t *mq_peer_cert(void *ssl,int index,size_t *len);
int mq_set_verify_handle(mq_engine *p,uintptr_t handle);

void mq_free(mq_engine *p);
int mq_ready(mq_engine *p);
int mq_rotate_socket(mq_engine *p,int fd);
int mq_h3_start(mq_engine *p,const char *password,uint64_t tx_bps,uint64_t rx_bps,int debug);
int mq_h3_status(mq_engine *p,int *udp);
int64_t mq_doh_start(mq_engine *p,const char *authority,const char *path,int post,const uint8_t *data,size_t len);
int mq_doh_result(mq_engine *p,int64_t id);
int mq_doh_cancel(mq_engine *p,int64_t id);
int64_t mq_masque_start(mq_engine *p,const char *authority,const char *path,const char *authorization,int udp);
int mq_masque_status(mq_engine *p);
int mq_masque_send(mq_engine *p,const uint8_t *ip,size_t len);
int mq_masque_receive(mq_engine *p,uint8_t *ip,size_t cap);
int mq_step(mq_engine *p, int wait_ms);
int mq_export(mq_engine *p, const uint8_t *label, size_t label_len,
    const uint8_t *context, size_t context_len, uint8_t *out, size_t out_len);
int64_t mq_open(mq_engine *p, int uni);
int mq_write(mq_engine *p, int64_t id, const uint8_t *data, size_t len, int fin);
int mq_read(mq_engine *p, int64_t id, uint8_t *data, size_t cap);
int mq_release(mq_engine *p, int64_t id);
int mq_send_datagram(mq_engine *p, const uint8_t *data, size_t len);
int mq_http_server(mq_server_listener *);
int64_t mq_http_submit(mq_engine *,int64_t,const uint8_t *,size_t,const uint8_t *,size_t);
int64_t mq_http_next(mq_engine *);
int mq_http_fields(mq_engine *,int64_t,uint8_t *,size_t);
int mq_http_cancel(mq_engine *,int64_t);
int mq_tuic_early_server(mq_server_listener *);
int mq_tuic_resume(mq_engine *,const uint8_t *,size_t,const uint8_t *);
int mq_tuic_ticket(mq_engine *,uint8_t *,size_t);
int mq_tuic_accepted(mq_engine *);
int mq_tuic_configure(mq_server_listener *,const uint8_t *,size_t,int);
int mq_tuic_receive(mq_engine *,uint8_t *,size_t);
int mq_tuic_verify(mq_engine *,const uint8_t *,const uint8_t *,size_t);
int mq_tuic_stream(mq_engine *,uint16_t,uint16_t,const uint8_t *,size_t,const uint8_t *,size_t);
int mq_tuic_send(mq_engine *p, uint16_t sid, uint16_t seq, const uint8_t *addr, size_t alen, const uint8_t *data, size_t len);
int mq_hy2_send(mq_engine *p,uint32_t sid,uint16_t seq,const char *addr,const uint8_t *data,size_t len);
int mq_hy2_response(mq_engine *p,int64_t id,struct hy2_tcp_response_stream *state,struct hy2_tcp_resp *out);
int mq_recv_datagram_out(mq_engine *p, uint8_t *data, size_t cap);
uint64_t mq_max_pending(mq_engine *p);
uint64_t mq_ack_bytes(mq_engine *p);
uint64_t mq_rx_drops(mq_engine *p);
int mq_wait_state(mq_engine *p,int *want_write);
int mq_wake_new(void);
void mq_wake_close(int fd);
int mq_wake_signal(int fd);
int mq_poll_fds(int sock,int wake,int want_write,int timeout);
int mq_poll_fds_with_previous(int sock,int previous,int wake,int want_write,int timeout);
int64_t mq_write_some(mq_engine *p,int64_t id,const uint8_t *data,size_t len,int fin);
int mq_abort(mq_engine *p,int64_t id,uint64_t code);
size_t mq_max_datagram(mq_engine *p);
int mq_stop_read(mq_engine *p,int64_t id);
int mq_finish(mq_engine *p,int64_t id);
#endif

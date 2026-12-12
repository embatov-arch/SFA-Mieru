#ifndef MQ_ENGINE_H
#define MQ_ENGINE_H
#include <stdint.h>
#include <stddef.h>
typedef struct mq_engine mq_engine;
mq_engine *mq_new(int fd, const char *ca, const char *host, const char *alpn, int cc);
void mq_free(mq_engine *p);
int mq_ready(mq_engine *p);
int mq_step(mq_engine *p, int wait_ms);
int mq_export(mq_engine *p, const uint8_t *label, size_t label_len,
    const uint8_t *context, size_t context_len, uint8_t *out, size_t out_len);
int64_t mq_open(mq_engine *p, int uni);
int mq_write(mq_engine *p, int64_t id, const uint8_t *data, size_t len, int fin);
int mq_read(mq_engine *p, int64_t id, uint8_t *data, size_t cap);
int mq_release(mq_engine *p, int64_t id);
int mq_send_datagram(mq_engine *p, const uint8_t *data, size_t len);
int mq_recv_datagram_out(mq_engine *p, uint8_t *data, size_t cap);
uint64_t mq_max_pending(mq_engine *p);
uint64_t mq_ack_bytes(mq_engine *p);
uint64_t mq_rx_drops(mq_engine *p);
int mq_wait_state(mq_engine *p,int *want_write);
int mq_wake_new(void);
void mq_wake_close(int fd);
int mq_wake_signal(int fd);
int mq_poll_fds(int sock,int wake,int want_write,int timeout);
int64_t mq_write_some(mq_engine *p,int64_t id,const uint8_t *data,size_t len,int fin);
int mq_abort(mq_engine *p,int64_t id,uint64_t code);
size_t mq_max_datagram(mq_engine *p);
int mq_stop_read(mq_engine *p,int64_t id);
int mq_finish(mq_engine *p,int64_t id);
#endif

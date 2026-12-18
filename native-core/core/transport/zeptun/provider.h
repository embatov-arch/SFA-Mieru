#ifndef MIRZA_ZEPTUN_PROVIDER_H
#define MIRZA_ZEPTUN_PROVIDER_H
#include "native_bridge.h"
#include <stdlib.h>

/* The context is a C allocation containing an integer runtime/cgo.Handle,
 * never a Go pointer. Only the handle is retained by Zeptun. */
typedef struct {
    uintptr_t handle;
    MirzaZeptunBindings bindings;
} MirzaZeptunProvider;

extern uint32_t mirza_go_stream_open(uintptr_t, uint16_t, uint64_t, ZeptunFlow *);
extern int mirza_go_stream_read(uintptr_t, uint16_t, uint64_t, uint8_t *, size_t);
extern int mirza_go_stream_write(uintptr_t, uint16_t, uint64_t, ZeptunNativeIOVec *, size_t);
extern int mirza_go_stream_shutdown(uintptr_t, uint16_t, uint64_t);
extern void mirza_go_stream_close(uintptr_t, uint16_t, uint64_t);
extern int mirza_go_stream_poll(uintptr_t, uint16_t, ZeptunNativeStreamEvent *);
extern uint32_t mirza_go_udp_open(uintptr_t, uint16_t, uint64_t, ZeptunFlow *, uint8_t *, size_t, uint16_t);
extern bool mirza_go_udp_send(uintptr_t, uint16_t, uint64_t, uint8_t *, size_t, uint16_t);
extern int mirza_go_udp_recv(uintptr_t, uint16_t, uint8_t *, size_t, ZeptunNativeUDPRx *);
extern void mirza_go_udp_close(uintptr_t, uint16_t, uint64_t);
extern bool mirza_go_protect(uintptr_t, int);

static inline uintptr_t provider_id(void *ctx) { return ((MirzaZeptunProvider *)ctx)->handle; }
static inline uint32_t stream_open_cb(void *c, uint16_t w, uint64_t t, const ZeptunFlow *f) { return mirza_go_stream_open(provider_id(c), w, t, (ZeptunFlow *)f); }
static inline int stream_read_cb(void *c, uint16_t w, uint64_t t, uint8_t *p, size_t n) { return mirza_go_stream_read(provider_id(c), w, t, p, n); }
static inline int stream_write_cb(void *c, uint16_t w, uint64_t t, const ZeptunNativeIOVec *v, size_t n) { return mirza_go_stream_write(provider_id(c), w, t, (ZeptunNativeIOVec *)v, n); }
static inline int stream_shutdown_cb(void *c, uint16_t w, uint64_t t) { return mirza_go_stream_shutdown(provider_id(c), w, t); }
static inline void stream_close_cb(void *c, uint16_t w, uint64_t t) { mirza_go_stream_close(provider_id(c), w, t); }
static inline int stream_poll_cb(void *c, uint16_t w, ZeptunNativeStreamEvent *e) { return mirza_go_stream_poll(provider_id(c), w, e); }
static inline uint32_t udp_open_cb(void *c, uint16_t w, uint64_t t, const ZeptunFlow *f, const uint8_t *p, size_t n, uint16_t s) { return mirza_go_udp_open(provider_id(c), w, t, (ZeptunFlow *)f, (uint8_t *)p, n, s); }
static inline bool udp_send_cb(void *c, uint16_t w, uint64_t t, const uint8_t *p, size_t n, uint16_t s) { return mirza_go_udp_send(provider_id(c), w, t, (uint8_t *)p, n, s); }
static inline int udp_recv_cb(void *c, uint16_t w, uint8_t *p, size_t n, ZeptunNativeUDPRx *r) { return mirza_go_udp_recv(provider_id(c), w, p, n, r); }
static inline void udp_close_cb(void *c, uint16_t w, uint64_t t) { mirza_go_udp_close(provider_id(c), w, t); }
static inline bool protect_cb(void *c, int fd) { return mirza_go_protect(provider_id(c), fd); }

static inline MirzaZeptunProvider *mirza_provider_new(uintptr_t handle, bool protect) {
    MirzaZeptunProvider *p = calloc(1, sizeof(*p));
    if (!p) return NULL;
    p->handle = handle;
    p->bindings = (MirzaZeptunBindings){
        .struct_size = sizeof(MirzaZeptunBindings), .version = MIRZA_ZEPTUN_BINDINGS_VERSION,
        .udp = {.struct_size = sizeof(ZeptunNativeUDPOps), .open = udp_open_cb, .send = udp_send_cb, .recv = udp_recv_cb, .close = udp_close_cb},
        .stream = {.struct_size = sizeof(ZeptunNativeStreamOps), .open = stream_open_cb, .read = stream_read_cb, .write = stream_write_cb, .shutdown = stream_shutdown_cb, .close = stream_close_cb, .poll = stream_poll_cb},
        .protect = protect ? protect_cb : NULL, .ctx = p
    };
    return p;
}
#endif

#ifndef MIRZA_ZEPTUN_NATIVE_BRIDGE_H
#define MIRZA_ZEPTUN_NATIVE_BRIDGE_H
#include <zeptun.h>
#include <stdint.h>

/* A native transport owns the callbacks and context until engine stop.
 * The UDP table is copied by Zeptun. No Go pointer may be stored in ctx.
 * This is a startup interface, not a second listener or network stack. */
#define MIRZA_ZEPTUN_BINDINGS_VERSION 2u
typedef struct {
    uint32_t struct_size;
    uint32_t version;
    ZeptunNativeUDPOps udp;
    ZeptunNativeStreamOps stream;
    zeptun_protect_cb protect;
    void *ctx;
} MirzaZeptunBindings;

static inline int mirza_zeptun_register(Zeptun *tun, const MirzaZeptunBindings *b) {
    if (!b || b->struct_size != sizeof(*b) ||
        b->version != MIRZA_ZEPTUN_BINDINGS_VERSION ||
        !b->stream.open || !b->stream.read || !b->stream.write || !b->stream.shutdown || !b->stream.close || !b->stream.poll ||
        b->stream.struct_size != sizeof(b->stream) || !b->udp.open || !b->udp.send || !b->udp.recv || !b->udp.close ||
        b->udp.struct_size != sizeof(b->udp)) return ZEPTUN_ERR_INVALID_ARGUMENT;
    int rc = zeptun_set_native_stream(tun, &b->stream, b->ctx);
    if (rc) return rc;
    rc = zeptun_set_native_udp(tun, &b->udp, b->ctx);
    if (rc) return rc;
    if (b->protect) rc = zeptun_set_protect_callback(tun, b->protect, b->ctx);
    return rc;
}
#endif

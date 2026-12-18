#ifndef MIRZA_MASQUE_SESSION_H
#define MIRZA_MASQUE_SESSION_H

#include "masque_server.h"

typedef struct {
    struct in_addr ipv4;
    struct in6_addr ipv6;
    int allocated;
    int has_v6;
} mq_masque_session;

static inline void mq_masque_session_release(
    mqvpn_addr_pool_t *pool, mq_masque_session *s)
{
    if (s->allocated)
        mqvpn_addr_pool_release(pool, &s->ipv4);
    memset(s, 0, sizeof(*s));
}

static inline int mq_masque_session_allocate(
    mqvpn_addr_pool_t *pool, mq_masque_session *s)
{
    if (s->allocated)
        return -1;

    if (mqvpn_addr_pool_alloc(pool, &s->ipv4) < 0)
        return -1;

    s->allocated = 1;

    if (pool->has_v6) {
        uint32_t offset =
            mqvpn_addr_pool_offset(pool, &s->ipv4);
        mqvpn_addr_pool_get6(pool, offset, &s->ipv6);
        s->has_v6 = 1;
    }

    return 0;
}

static inline int mq_masque_append_capsule(
    uint8_t *out, size_t cap, size_t *used,
    uint64_t type, const uint8_t *payload, size_t len)
{
    size_t written = 0;

    if (*used > cap)
        return -1;

    if (xqc_h3_ext_capsule_encode(
            out + *used, cap - *used, &written,
            type, payload, len) != XQC_OK)
        return -1;

    *used += written;
    return 0;
}

static inline int mq_masque_session_capsules(
    const mq_masque_session *s,
    uint8_t *out, size_t cap)
{
    uint8_t payload[48];
    size_t used = 0, n;

    if (!s->allocated)
        return -1;

    n = svr_put_assigned_addr(
        payload, 4, &s->ipv4.s_addr, 32);

    if (mq_masque_append_capsule(
            out, cap, &used,
            XQC_H3_CAPSULE_ADDRESS_ASSIGN, payload, n))
        return -1;

    if (s->has_v6) {
        n = svr_put_assigned_addr(
            payload, 6, &s->ipv6, 128);

        if (mq_masque_append_capsule(
                out, cap, &used,
                XQC_H3_CAPSULE_ADDRESS_ASSIGN, payload, n))
            return -1;
    }

    n = svr_put_route_all(payload, 4);

    if (mq_masque_append_capsule(
            out, cap, &used,
            XQC_H3_CAPSULE_ROUTE_ADVERTISEMENT, payload, n))
        return -1;

    if (s->has_v6) {
        n = svr_put_route_all(payload, 6);

        if (mq_masque_append_capsule(
                out, cap, &used,
                XQC_H3_CAPSULE_ROUTE_ADVERTISEMENT, payload, n))
            return -1;
    }

    return (int)used;
}

static inline int mq_masque_source_allowed(
    const mq_masque_session *s,
    const uint8_t *pkt, size_t len)
{
    if (!s->allocated || !pkt || !len)
        return 0;

    if (xqc_h3_ext_masque_validate_ip_packet(
            pkt, len) != XQC_OK)
        return 0;

    if ((pkt[0] >> 4) == 4)
        return len >= 20 &&
            memcmp(pkt + 12, &s->ipv4.s_addr, 4) == 0;

    return s->has_v6 && len >= 40 &&
        (pkt[0] >> 4) == 6 &&
        memcmp(pkt + 8, &s->ipv6, 16) == 0;
}

#endif

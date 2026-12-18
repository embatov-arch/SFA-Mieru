
#include <openssl/rand.h>
#include <sys/types.h>
#include <stddef.h>

static ssize_t mq_secure_random(void *buf, size_t len, unsigned int flags) {
    (void)flags;
    return RAND_bytes(buf, len) == 1 ? (ssize_t)len : -1;
}

//go:build linux && cgo && with_ngtcp2

/* Derived from splify2/steer, src/proto/hysteria2/hy2wire.{c,h},
 * commit 0418206867c5306d9f06cac9c0081d73abc834f2.
 * SPDX-License-Identifier: GPL-3.0-only
 * Original upstream comments retained in the selected sections.
 * Mirza adaptation: QUIC varints, TCP/UDP framing and native UDP reassembly;
 * HTTP/3/QPACK are owned by nghttp3.
 * See LICENSE.steer. */
/* Провод hysteria2 — см. hy2wire.h. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/random.h>

#include "hy2wire.h"

/* ---- целые QUIC ---------------------------------------------------------------------------- */

size_t hy2_varint_len(uint64_t v) {
    if (v < (1ull << 6)) return 1;
    if (v < (1ull << 14)) return 2;
    if (v < (1ull << 30)) return 4;
    if (v <= HY2_VARINT_MAX) return 8;
    return 0;
}

size_t hy2_varint_put(uint8_t *out, size_t cap, uint64_t v) {
    size_t l = hy2_varint_len(v);
    if (!l || cap < l) return 0;
    switch (l) {
    case 1: out[0] = (uint8_t)v; break;
    case 2: out[0] = (uint8_t)(0x40 | (v >> 8)); out[1] = (uint8_t)v; break;
    case 4:
        out[0] = (uint8_t)(0x80 | (v >> 24)); out[1] = (uint8_t)(v >> 16);
        out[2] = (uint8_t)(v >> 8); out[3] = (uint8_t)v;
        break;
    default:
        out[0] = (uint8_t)(0xc0 | (v >> 56));
        for (int i = 1; i < 8; i++) out[i] = (uint8_t)(v >> (8 * (7 - i)));
    }
    return l;
}

size_t hy2_varint_get(const uint8_t *d, size_t n, uint64_t *v) {
    if (!n) return 0;
    size_t l = (size_t)1 << (d[0] >> 6);
    if (n < l) return 0;
    uint64_t x = d[0] & 0x3f;
    for (size_t i = 1; i < l; i++) x = (x << 8) | d[i];
    *v = x;
    return l;
}

/* Писатель с проверкой предела: первое переполнение помнится, дальше ничего не пишется, и
 * вызывающий проверяет один раз в конце. Иначе каждая строка сборки кадра несла бы свой if. */
struct wr {
    uint8_t *p;
    size_t cap, n;
    int over;
};
static void w_bytes(struct wr *w, const void *d, size_t n) {
    if (w->over || n > w->cap - w->n) { w->over = 1; return; }
    if (n) memcpy(w->p + w->n, d, n);
    w->n += n;
}
static void w_u8(struct wr *w, unsigned v) { uint8_t b = (uint8_t)v; w_bytes(w, &b, 1); }
static void w_vi(struct wr *w, uint64_t v) {
    uint8_t b[8];
    size_t l = hy2_varint_put(b, sizeof b, v);
    if (!l) { w->over = 1; return; }
    w_bytes(w, b, l);
}
static void w_pad(struct wr *w, size_t n) {
    /* Набивка — печатные знаки: сервер её не читает, а в отладочном журнале эталона видно, что это. */
    static const char al[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    if (!n) return;
    if (w->over || n > w->cap - w->n) { w->over = 1; return; }
    uint8_t *r = w->p + w->n;
    if (mq_secure_random(r, n, 0) != (ssize_t)n) memset(r, 0x55, n);
    for (size_t i = 0; i < n; i++) r[i] = (uint8_t)al[r[i] % (sizeof al - 1)];
    w->n += n;
}

/* ---- TCP ------------------------------------------------------------------------------------ */

size_t hy2_tcp_request(uint8_t *out, size_t cap, const char *host, uint16_t port, size_t pad) {
    char addr[300];
    int l = strchr(host, ':') ? snprintf(addr, sizeof addr, "[%s]:%u", host, port)
                              : snprintf(addr, sizeof addr, "%s:%u", host, port);
    if (l <= 0 || (size_t)l >= sizeof addr) return 0;
    struct wr w = { out, cap, 0, 0 };
    w_vi(&w, HY2_TCP_REQ_ID);
    w_vi(&w, (uint64_t)l);
    w_bytes(&w, addr, (size_t)l);
    w_vi(&w, pad);
    w_pad(&w, pad);
    return w.over ? 0 : w.n;
}

int hy2_tcp_response_feed(struct hy2_tcp_response_stream *s,const uint8_t *data,size_t n,
                          size_t *consumed,struct hy2_tcp_resp *response) {
    *consumed=0;
    if(!data&&n) s->result=-1;
    while(*consumed<n&&!s->result) {
        if(s->phase==2||s->phase==4) {
            size_t take=s->remaining<n-*consumed?(size_t)s->remaining:n-*consumed;
            if(s->phase==2) {
                size_t keep=sizeof s->response.msg-1-s->kept;
                if(keep>take) keep=take;
                if(keep) memcpy(s->response.msg+s->kept,data+*consumed,keep);
                s->kept+=keep;s->response.msg[s->kept]=0;
            }
            *consumed+=take;s->remaining-=take;
            if(!s->remaining) { if(s->phase==2) s->phase=3;else s->result=1; }
            continue;
        }
        uint8_t byte=data[(*consumed)++];
        if(!s->phase) { s->response.ok=byte==0;s->phase=1;continue; }
        if(!s->var_have) { s->var_need=1u<<(byte>>6);s->value=byte&63u; }
        else s->value=(s->value<<8)|byte;
        if(++s->var_have<s->var_need) continue;
        s->var_have=0;
        if(s->value>4096) { s->result=-1;break; }
        s->remaining=s->value;
        if(s->phase==1) s->phase=s->remaining?2:3;
        else if(s->remaining) s->phase=4;
        else s->result=1;
    }
    if(s->result==1) *response=s->response;
    return s->result;
}
int hy2_tcp_response(const uint8_t *data,size_t n,struct hy2_tcp_resp *response) {
    struct hy2_tcp_response_stream stream={0};size_t consumed;
    memset(response,0,sizeof *response);
    int result=hy2_tcp_response_feed(&stream,data,n,&consumed,response);
    return result>0?(int)consumed:result;
}

/* Server request parser. Only the address is retained; padding is
 * consumed directly and the first application byte remains unread. */
int hy2_tcp_request_feed(struct hy2_tcp_request_stream *s,const uint8_t *data,size_t n,
                         size_t *consumed,struct hy2_tcp_req *request) {
    if(!s||!consumed||!request)return -1;
    *consumed=0;
    if(!data&&n)s->result=-1;
    while(*consumed<n&&!s->result){
        if(s->phase==2||s->phase==4){
            size_t take=s->remaining<n-*consumed?(size_t)s->remaining:n-*consumed;
            if(s->phase==2){
                if(memchr(data+*consumed,0,take)){s->result=-1;break;}
                memcpy(s->request.addr+s->kept,data+*consumed,take);
                s->kept+=take;s->request.addr[s->kept]=0;
            }
            *consumed+=take;s->remaining-=take;
            if(!s->remaining){if(s->phase==2)s->phase=3;else s->result=1;}
            continue;
        }
        uint8_t b=data[(*consumed)++];
        if(!s->var_have){s->var_need=1u<<(b>>6);s->value=b&63u;}
        else s->value=(s->value<<8)|b;
        if(++s->var_have<s->var_need)continue;
        s->var_have=0;
        switch(s->phase){
        case 0:
            if(s->value!=HY2_TCP_REQ_ID)s->result=-1;
            else s->phase=1;
            break;
        case 1:
            if(!s->value||s->value>HY2_MAX_ADDRESS)s->result=-1;
            else{s->remaining=s->value;s->phase=2;}
            break;
        case 3:
            if(s->value>HY2_MAX_PADDING)s->result=-1;
            else if(s->value){s->remaining=s->value;s->phase=4;}
            else s->result=1;
            break;
        default:s->result=-1;break;
        }
    }
    if(s->result==1)*request=s->request;
    return s->result;
}
size_t hy2_tcp_reply(uint8_t *out,size_t cap,int ok,const char *message,size_t padding){
    if(!out||padding>HY2_MAX_PADDING)return 0;
    size_t len=message?strlen(message):0;
    if(len>HY2_MAX_PADDING)return 0;
    struct wr w={out,cap,0,0};
    w_u8(&w,ok?0:1);w_vi(&w,len);w_bytes(&w,message,len);
    w_vi(&w,padding);w_pad(&w,padding);
    return w.over?0:w.n;
}

/* ---- UDP ------------------------------------------------------------------------------------ */

size_t hy2_udp_header(uint8_t *out, size_t cap, uint32_t sid, uint16_t pkt, uint8_t frag,
                      uint8_t nfrag, const char *addr) {
    struct wr w = { out, cap, 0, 0 };
    uint8_t h[8] = { (uint8_t)(sid >> 24), (uint8_t)(sid >> 16), (uint8_t)(sid >> 8), (uint8_t)sid,
                     (uint8_t)(pkt >> 8), (uint8_t)pkt, frag, nfrag };
    w_bytes(&w, h, sizeof h);
    size_t al = strlen(addr);
    w_vi(&w, al);
    w_bytes(&w, addr, al);
    return w.over ? 0 : w.n;
}

int hy2_udp_parse(const uint8_t *d, size_t n, struct hy2_udp_msg *m) {
    if (n < 9) return -1;
    m->sid = (uint32_t)d[0] << 24 | (uint32_t)d[1] << 16 | (uint32_t)d[2] << 8 | d[3];
    m->pkt = (uint16_t)(d[4] << 8 | d[5]);
    m->frag = d[6];
    m->nfrag = d[7];
    uint64_t al;
    size_t k = hy2_varint_get(d + 8, n - 8, &al);
    if (!k || !al || al >= sizeof m->addr || n - 8 - k < al || memchr(d+8+k,0,(size_t)al)) return -1;
    memcpy(m->addr, d + 8 + k, (size_t)al);
    m->addr[al] = '\0';
    m->data = d + 8 + k + al;
    m->n = n - 8 - k - (size_t)al;
    if (!m->nfrag || m->frag >= m->nfrag) return -1;
    return 0;
}


int hy2_udp_plan_init(struct hy2_udp_plan *p,size_t max_frame,uint32_t sid,
                      uint16_t seq,const char *addr,size_t len){
    if(!p||!addr||!*addr||strlen(addr)>HY2_MAX_ADDRESS||len>HY2_MAX_UDP_PAYLOAD)return -1;
    memset(p,0,sizeof(*p));
    size_t h=hy2_udp_header(p->header,sizeof(p->header),sid,seq,0,1,addr);
    if(!h||max_frame<=h)return -1;
    size_t chunk=max_frame-h;
    size_t count=len?1+(len-1)/chunk:1;
    if(count>255||(count>1&&!seq))return -1;
    if(count==1)p->header[4]=p->header[5]=0;
    p->header[7]=(uint8_t)count;
    p->header_len=h;p->chunk=chunk;p->count=count;p->length=len;
    return 0;
}
size_t hy2_udp_plan_fragment(const struct hy2_udp_plan *p,size_t i,
                              const uint8_t *data,uint8_t *out,size_t cap){
    if(!p||!out||i>=p->count||!p->chunk||(!data&&p->length))return 0;
    size_t off=i*p->chunk,n=p->length-off;
    if(n>p->chunk)n=p->chunk;
    if(p->header_len>cap||n>cap-p->header_len)return 0;
    memcpy(out,p->header,p->header_len);out[6]=(uint8_t)i;
    if(n)memcpy(out+p->header_len,data+off,n);
    return p->header_len+n;
}

/* ---- BLAKE2b-256 ---------------------------------------------------------------------------- */

static const uint64_t B2IV[8] = {
    0x6a09e667f3bcc908ull, 0xbb67ae8584caa73bull, 0x3c6ef372fe94f82bull, 0xa54ff53a5f1d36f1ull,
    0x510e527fade682d1ull, 0x9b05688c2b3e6c1full, 0x1f83d9abfb41bd6bull, 0x5be0cd19137e2179ull,
};
static const uint8_t B2S[12][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
    { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
    { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
    { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
    { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
    { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
    { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
    { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
    { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 },
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
};
#define ROTR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))
#define B2G(a, b, c, d, x, y) do { \
    v[a] = v[a] + v[b] + (x); v[d] = ROTR64(v[d] ^ v[a], 32); \
    v[c] = v[c] + v[d];       v[b] = ROTR64(v[b] ^ v[c], 24); \
    v[a] = v[a] + v[b] + (y); v[d] = ROTR64(v[d] ^ v[a], 16); \
    v[c] = v[c] + v[d];       v[b] = ROTR64(v[b] ^ v[c], 63); } while (0)

static void b2_compress(uint64_t h[8], const uint8_t blk[128], uint64_t t, int last) {
    uint64_t v[16], m[16];
    for (int i = 0; i < 16; i++) {
        m[i] = 0;
        for (int j = 7; j >= 0; j--) m[i] = (m[i] << 8) | blk[i * 8 + j];
    }
    for (int i = 0; i < 8; i++) { v[i] = h[i]; v[i + 8] = B2IV[i]; }
    v[12] ^= t;                                 /* счётчик байт: старшие 64 бита нужны при 2^64+ */
    if (last) v[14] = ~v[14];
    for (int r = 0; r < 12; r++) {
        const uint8_t *s = B2S[r];
        B2G(0, 4, 8, 12, m[s[0]], m[s[1]]);
        B2G(1, 5, 9, 13, m[s[2]], m[s[3]]);
        B2G(2, 6, 10, 14, m[s[4]], m[s[5]]);
        B2G(3, 7, 11, 15, m[s[6]], m[s[7]]);
        B2G(0, 5, 10, 15, m[s[8]], m[s[9]]);
        B2G(1, 6, 11, 12, m[s[10]], m[s[11]]);
        B2G(2, 7, 8, 13, m[s[12]], m[s[13]]);
        B2G(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (int i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
}

void hy2_blake2b256(uint8_t out[32], const uint8_t *in, size_t n) {
    uint64_t h[8];
    for (int i = 0; i < 8; i++) h[i] = B2IV[i];
    h[0] ^= 0x01010000ull ^ 32;                 /* параметры: длина выхода 32, без ключа, fanout=depth=1 */
    uint64_t t = 0;
    while (n > 128) {
        t += 128;
        b2_compress(h, in, t, 0);
        in += 128; n -= 128;
    }
    uint8_t last[128];
    memset(last, 0, sizeof last);
    if (n) memcpy(last, in, n);
    t += n;
    b2_compress(h, last, t, 1);
    for (int i = 0; i < 32; i++) out[i] = (uint8_t)(h[i / 8] >> (8 * (i % 8)));
}

/* ---- Salamander ----------------------------------------------------------------------------- */

void hy2_salamander_init(struct hy2_salamander *s, const char *password) {
    size_t l = strlen(password);
    if (l > sizeof s->key) l = sizeof s->key;
    memcpy(s->key, password, l);
    s->keylen = l;
}

/* Ключ потока пакета: BLAKE2b-256(ключ || соль). */
static void sm_stream(const struct hy2_salamander *s, const uint8_t *salt, uint8_t k[32]) {
    uint8_t in[sizeof s->key + HY2_SALT];
    memcpy(in, s->key, s->keylen);
    memcpy(in + s->keylen, salt, HY2_SALT);
    hy2_blake2b256(k, in, s->keylen + HY2_SALT);
}

size_t hy2_salamander_tx_salt(const struct hy2_salamander *s, const uint8_t salt[HY2_SALT],
                              uint8_t *dst, const uint8_t *src, size_t n) {
    uint8_t k[32];
    sm_stream(s, salt, k);
    memmove(dst + HY2_SALT, src, n);
    memcpy(dst, salt, HY2_SALT);
    for (size_t i = 0; i < n; i++) dst[HY2_SALT + i] ^= k[i % 32];
    return n + HY2_SALT;
}

size_t hy2_salamander_tx(void *user, uint8_t *dst, const uint8_t *src, size_t n) {
    uint8_t salt[HY2_SALT];
    if (mq_secure_random(salt, sizeof salt, 0) != (ssize_t)sizeof salt) return 0;
    return hy2_salamander_tx_salt(user, salt, dst, src, n);
}

size_t hy2_salamander_rx(void *user, uint8_t *dst, const uint8_t *src, size_t n) {
    if (n <= HY2_SALT) return 0;
    uint8_t k[32];
    sm_stream(user, src, k);
    size_t m = n - HY2_SALT;
    /* Соль читается до сдвига: при dst == src memmove затрёт её первой. */
    memmove(dst, src + HY2_SALT, m);
    for (size_t i = 0; i < m; i++) dst[i] ^= k[i % 32];
    return m;
}


/* ---- Gecko ---------------------------------------------------------------------------------- */

#include <time.h>

#define GK_HDR 5                /* geckoHeaderSize */
#define GK_CHUNK 1500           /* место под кусок при сборке: датаграмма QUIC не длиннее */
#define GK_TTL_MS 8000          /* geckoReassemblyTTL */

static uint32_t gk_rand(uint32_t n) {
    uint32_t r;
    if (mq_secure_random(&r, sizeof r, 0) != (ssize_t)sizeof r) r = (uint32_t)time(NULL) * 2654435761u;
    return n <= 1 ? 0 : r % n;
}

static uint64_t gk_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

int hy2_gecko_init(struct hy2_gecko *g, const char *password, unsigned minp, unsigned maxp) {
    memset(g, 0, sizeof *g);
    if (!minp) minp = HY2_GECKO_MIN_DEF;
    if (!maxp) maxp = HY2_GECKO_MAX_DEF;
    if (minp > maxp || maxp > 2048) return -1;
    hy2_salamander_init(&g->sm, password);
    g->minp = minp;
    g->maxp = maxp;
    return 0;
}

void hy2_gecko_free(struct hy2_gecko *g) {
    for (int i = 0; i < HY2_GECKO_SLOTS; i++) { free(g->slot[i].buf); g->slot[i].buf = NULL; g->slot[i].used = 0; }
}

int hy2_gecko_tx(void *user, const uint8_t *src, size_t n,
                 void (*out)(void *ctx, const uint8_t *d, size_t n), void *ctx) {
    struct hy2_gecko *g = user;
    uint8_t frame[2600], wire[2700];
    if (!n || n > 2048) return -1;
    if (!(src[0] & 0x80)) {                                 /* короткий заголовок — как есть */
        size_t l = hy2_salamander_tx(&g->sm, wire, src, n);
        if (!l) return -1;
        out(ctx, wire, l);
        return 0;
    }
    unsigned chunks = 2 + gk_rand(7);                       /* 2..8 */
    size_t csz = n / chunks;
    uint8_t msgid = ++g->msgid;
    for (unsigned i = 0; i < chunks; i++) {
        size_t start = i * csz, end = i < chunks - 1 ? start + csz : n, clen = end - start;
        /* Набивка доводит итоговую датаграмму (соль + заголовок + набивка + кусок) до случайного
         * размера в [minp, maxp]; кусок больше maxp остаётся без набивки (randomPadLen эталона). */
        size_t base = HY2_SALT + GK_HDR + clen, lo = base > g->minp ? base : g->minp, pad = 0;
        if (lo <= g->maxp) pad = lo - base + gk_rand((uint32_t)(g->maxp - lo + 1));
        if (GK_HDR + pad + clen > sizeof frame) return -1;
        frame[0] = 0x80;
        frame[1] = msgid;
        frame[2] = (uint8_t)(i << 4 | (chunks & 0x0f));
        frame[3] = (uint8_t)(pad >> 8);
        frame[4] = (uint8_t)pad;
        if (pad && mq_secure_random(frame + GK_HDR, pad, 0) != (ssize_t)pad) memset(frame + GK_HDR, 0x5a, pad);
        memcpy(frame + GK_HDR + pad, src + start, clen);
        size_t l = hy2_salamander_tx(&g->sm, wire, frame, GK_HDR + pad + clen);
        if (!l) return -1;
        out(ctx, wire, l);
    }
    return 0;
}

/* dst вмещает собранный пакет — до 8 кусков по GK_CHUNK (QUIC даёт фильтру свой буфер
 * QC_FILTER_RX_MAX, а не слот приёма: сборка на месте писала за его границу, I-517). */
size_t hy2_gecko_rx(void *user, uint8_t *dst, const uint8_t *src, size_t n) {
    struct hy2_gecko *g = user;
    uint8_t *buf=dst;
    if (n > 2200 + HY2_SALT) return 0;
    size_t m = hy2_salamander_rx(&g->sm, buf, src, n);
    return hy2_gecko_rx_decoded(g,dst,m);
}
size_t hy2_gecko_rx_decoded(struct hy2_gecko *g,uint8_t *dst,size_t m){
    uint8_t *buf=dst;
    if (!m) return 0;
    if (!(buf[0] & 0x80)) { return m; }        /* обычный пакет */
    if (m < GK_HDR) return 0;
    uint8_t msgid = buf[1], idx = buf[2] >> 4, total = buf[2] & 0x0f;
    size_t pad = (size_t)buf[3] << 8 | buf[4];
    if (total < 2 || total > 8 || idx >= total || GK_HDR + pad > m) return 0;
    const uint8_t *chunk = buf + GK_HDR + pad;
    size_t clen = m - GK_HDR - pad;
    if (clen > GK_CHUNK) return 0;
    uint64_t now = gk_now_ms();
    struct hy2_gecko_slot *s = NULL, *use = &g->slot[0];
    for (int i = 0; i < HY2_GECKO_SLOTS; i++) {
        struct hy2_gecko_slot *c = &g->slot[i];
        if (c->used && now - c->at_ms > GK_TTL_MS) c->used = 0;     /* протухшая сборка */
        if (c->used && c->msgid == msgid) s = c;
        if (!c->used) use = c;
    }
    if (s && s->total != total) return 0;                   /* несогласованное число кусков */
    if (!s) {
        /* Новая сборка в хвосте. При равном времени приёма порядок
         * сохраняется. Сдвигаем только описания, сами куски остаются на месте. */
        uint8_t *buf = use->buf ? use->buf : malloc((size_t)8 * GK_CHUNK);
        if (!buf) return 0;
        s = &g->slot[HY2_GECKO_SLOTS - 1];
        if (use != s) memmove(use, use + 1, (size_t)(s - use) * sizeof *s);
        s->buf = buf;
        s->used = 1; s->msgid = msgid; s->total = total; s->got = 0; s->at_ms = now;
        memset(s->len, 0, sizeof s->len);
    }
    if (s->len[idx]) return 0;                              /* повтор куска */
    memcpy(s->buf + (size_t)idx * GK_CHUNK, chunk, clen);
    s->len[idx] = (uint16_t)(clen ? clen : 0xffff);         /* 0xffff — пустой кусок помечен, но занят */
    if (++s->got < s->total) return 0;
    size_t tot = 0;
    for (unsigned i = 0; i < s->total; i++) {
        size_t l = s->len[i] == 0xffff ? 0 : s->len[i];
        memcpy(dst + tot, s->buf + (size_t)i * GK_CHUNK, l);
        tot += l;
    }
    s->used = 0;
    return tot;
}


/* ---- сборка фрагментов ---- */

struct hy2_rasm {
    struct hy2_rasm *next;
    uint64_t t;                 /* когда пришёл первый фрагмент */
    uint32_t total;             /* сумма длин пришедших */
    unsigned charge;            /* allocated metadata and fragment bytes */
    uint16_t pkt;
    char address[264]; /* bind fragmented bytes to one original destination */
    uint8_t n, got;
    struct { uint8_t *p; uint16_t len; } fr[];
};
size_t hy2_rasm_local_bytes(const struct hy2_rasm *head){
    size_t total=0;for(;head;head=head->next)total+=head->charge;return total;
}
size_t hy2_rasm_required(const struct hy2_rasm *head,const struct hy2_udp_msg *m){
    if(!m||!m->nfrag||m->frag>=m->nfrag||m->n>65507||!memchr(m->addr,0,sizeof m->addr))return SIZE_MAX;
    size_t metadata=sizeof(struct hy2_rasm)+(size_t)m->nfrag*sizeof head->fr[0];
    size_t fragment=m->n?m->n:1;
    for(;head;head=head->next)if(head->pkt==m->pkt&&head->n==m->nfrag&&!strcmp(head->address,m->addr)){
        if(head->fr[m->frag].p)return 0;
        size_t complete=head->got+1==head->n?(size_t)head->total+m->n:0;
        if(head->got+1==head->n&&!complete)complete=1;
        return fragment+complete;
    }
    return metadata+fragment+(m->nfrag==1?fragment:0);
}
static unsigned rasm_entries,rasm_bytes;
static int rasm_reserve(unsigned *counter,unsigned amount,unsigned limit) {
    unsigned old=__atomic_load_n(counter,__ATOMIC_RELAXED);
    do { if(old>limit||amount>limit-old) return 0; }
    while(!__atomic_compare_exchange_n(counter,&old,old+amount,0,__ATOMIC_RELAXED,__ATOMIC_RELAXED));
    return 1;
}
void hy2_rasm_usage(unsigned *entries,unsigned *bytes) {
    if(entries) *entries=__atomic_load_n(&rasm_entries,__ATOMIC_RELAXED);
    if(bytes) *bytes=__atomic_load_n(&rasm_bytes,__ATOMIC_RELAXED);
}
static void rasm_free_one(struct hy2_rasm *r) {
    for (unsigned i = 0; i < r->n; i++) free(r->fr[i].p);
    __atomic_sub_fetch(&rasm_bytes,r->charge,__ATOMIC_RELAXED);
    __atomic_sub_fetch(&rasm_entries,1,__ATOMIC_RELAXED);
    free(r);
}
void hy2_rasm_expire(struct hy2_rasm **head,uint64_t now_ms) {
    if(!head) return;
    for(struct hy2_rasm **p=head;*p;) {
        struct hy2_rasm *r=*p;
        if(now_ms<r->t||now_ms-r->t>=HY2_RASM_TTL_MS) { *p=r->next;rasm_free_one(r); }
        else p=&r->next;
    }
}

void hy2_rasm_free(struct hy2_rasm **head) {
    while (*head) {
        struct hy2_rasm *r = *head;
        *head = r->next;
        rasm_free_one(r);
    }
}

static uint8_t *rasm_feed(struct hy2_rasm **head, const struct hy2_udp_msg *m, uint64_t now_ms, size_t pre,
                       size_t *total, size_t limit) {
    if (!head || !m || !total) return NULL;
    *total = 0;
    if (!m->nfrag || m->frag >= m->nfrag || m->n > limit || (!m->data && m->n)) return NULL;
    if(!memchr(m->addr,0,sizeof m->addr))return NULL;
    struct hy2_rasm *r = NULL, **pp = head, **oldest = head;
    unsigned count = 0;
    while (*pp) {
        struct hy2_rasm *c = *pp;
        /* Expiry precedes identity matching: a wrapped/reused packet ID must
         * never resurrect an old partial packet. Inconsistent fragment counts
         * for one ID replace the old assembly rather than multiplying it. */
        if (now_ms < c->t || now_ms - c->t >= HY2_RASM_TTL_MS ||
            (c->pkt == m->pkt && (c->n != m->nfrag || strcmp(c->address,m->addr)))) {
            *pp = c->next; rasm_free_one(c); continue;
        }
        if (c->pkt == m->pkt) r = c;
        oldest = pp;  /* новые сборки идут в голову, в том числе в одну миллисекунду */
        count++;
        pp = &c->next;
    }
    if (!r) {
        if (count >= HY2_RASM_MAX) {
            struct hy2_rasm *old = *oldest;
            *oldest = old->next; rasm_free_one(old);
        }
        unsigned metadata=(unsigned)(sizeof *r+(size_t)m->nfrag*sizeof r->fr[0]);
        if(!rasm_reserve(&rasm_entries,1,HY2_RASM_TOTAL_ENTRIES)) return NULL;
        if(!rasm_reserve(&rasm_bytes,metadata,HY2_RASM_TOTAL_BYTES)) {
            __atomic_sub_fetch(&rasm_entries,1,__ATOMIC_RELAXED);return NULL;
        }
        r=calloc(1,metadata);
        if(!r) {
            __atomic_sub_fetch(&rasm_bytes,metadata,__ATOMIC_RELAXED);
            __atomic_sub_fetch(&rasm_entries,1,__ATOMIC_RELAXED);return NULL;
        }
        r->charge=metadata;
        r->t = now_ms;
        r->pkt = m->pkt;
        memcpy(r->address,m->addr,strlen(m->addr)+1);
        r->n = m->nfrag;
        r->next = *head;
        *head = r;
    }
    if (r->fr[m->frag].p) return NULL;                  /* повтор фрагмента */
    if (m->n > limit - r->total) {
        for (pp = head; *pp != r; pp = &(*pp)->next) {}
        *pp = r->next; rasm_free_one(r); return NULL;
    }
    unsigned charge=m->n?(unsigned)m->n:1;
    if(!rasm_reserve(&rasm_bytes,charge,HY2_RASM_TOTAL_BYTES)) {
        if(!r->got) { for(pp=head;*pp!=r;pp=&(*pp)->next) {} *pp=r->next;rasm_free_one(r); }
        return NULL;
    }
    r->fr[m->frag].p=malloc(charge);
    if(!r->fr[m->frag].p) {
        __atomic_sub_fetch(&rasm_bytes,charge,__ATOMIC_RELAXED);
        if(!r->got) { for(pp=head;*pp!=r;pp=&(*pp)->next) {} *pp=r->next;rasm_free_one(r); }
        return NULL;
    }
    r->charge+=charge;
    if (m->n) memcpy(r->fr[m->frag].p, m->data, m->n);
    r->fr[m->frag].len = (uint16_t)m->n;
    r->total += (uint32_t)m->n;
    if (++r->got < r->n) return NULL;
    for (pp = head; *pp != r; pp = &(*pp)->next) {}
    *pp = r->next;
    size_t allocation = pre <= SIZE_MAX - r->total ? pre + r->total : 0;
    uint8_t *blk = allocation || (!pre && !r->total) ? malloc(allocation ? allocation : 1) : NULL;
    if (blk) {
        size_t t = pre;
        for (unsigned i = 0; i < r->n; i++) { memcpy(blk + t, r->fr[i].p, r->fr[i].len); t += r->fr[i].len; }
        *total = r->total;
    }
    rasm_free_one(r);
    return blk;
}

uint8_t *hy2_rasm_feed(struct hy2_rasm **head,const struct hy2_udp_msg *m,
                       uint64_t now,size_t pre,size_t *total){
    return rasm_feed(head,m,now,pre,total,65507);
}

/* Only TUIC fragment zero carries the destination. Preserve its binary
 * address as a prefix until all fragments have arrived in any order. */
uint8_t *tuic_rasm_feed(struct hy2_rasm **head,const uint8_t *b,size_t n,
                        uint64_t now,size_t *total){
    if(n<11||b[0]!=5||b[1]!=2||b[6]<2||b[7]>=b[6])return NULL;
    size_t size=((size_t)b[8]<<8)|b[9];
    if(size>n-11||n-10-size>259||n-10>65535)return NULL;
    if(b[7]&&(n!=11+size||b[10]!=255))return NULL;
    struct hy2_udp_msg m={.pkt=(b[4]<<8)|b[5],.frag=b[7],.nfrag=b[6],
        .data=b+(b[7]?11:10),.n=b[7]?size:n-10};
    return rasm_feed(head,&m,now,0,total,65507+259);
}

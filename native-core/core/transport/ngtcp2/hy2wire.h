/* Derived from splify2/steer, src/proto/hysteria2/hy2wire.{c,h},
 * commit 0418206867c5306d9f06cac9c0081d73abc834f2.
 * SPDX-License-Identifier: GPL-3.0-only
 * Original upstream comments retained in the selected sections.
 * Mirza adaptation: QUIC varints, TCP/UDP framing and native UDP reassembly;
 * HTTP/3/QPACK are owned by nghttp3.
 * See LICENSE.steer. */
#ifndef MIRZA_STEER_HY2WIRE_H
#define MIRZA_STEER_HY2WIRE_H
#include <stddef.h>
#include <stdint.h>
/* ---- целые QUIC (RFC 9000, 16) ---- */
#define HY2_VARINT_MAX ((1ull << 62) - 1)
/* Записать; возвращает длину (1, 2, 4, 8) или 0, если значение больше 2^62 - 1 либо out мал. */
size_t hy2_varint_put(uint8_t *out, size_t cap, uint64_t v);
/* Прочитать; возвращает длину или 0, если байтов не хватает. */
size_t hy2_varint_get(const uint8_t *d, size_t n, uint64_t *v);
size_t hy2_varint_len(uint64_t v);

/* ---- TCP ---- */
#define HY2_TCP_REQ_ID 0x401
/* TCPRequest: 0x401, адрес «хост:порт», набивка. Хост IPv6 — в скобках. Возвращает длину или 0. */
size_t hy2_tcp_request(uint8_t *out, size_t cap, const char *host, uint16_t port, size_t pad);
struct hy2_tcp_resp {
    int  ok;                    /* status 0 */
    char msg[128];              /* сообщение сервера при отказе (обрезано) */
};
/* Разобрать TCPResponse с начала потока. Возвращает: >0 — сколько байт заняла (дальше идут данные
 * потока); 0 — данных мало; -1 — негоден. */
int hy2_tcp_response(const uint8_t *d, size_t n, struct hy2_tcp_resp *r);
/* Incremental response header only. Zero-initialize; returns1 complete,0 more,
 * -1 invalid. consumed excludes coalesced payload; no payload buffering. */
struct hy2_tcp_response_stream {
    struct hy2_tcp_resp response;
    uint64_t value,remaining;
    size_t kept;
    unsigned phase,var_have,var_need;
    int result;
};
int hy2_tcp_response_feed(struct hy2_tcp_response_stream *,const uint8_t *,size_t,
                          size_t *consumed,struct hy2_tcp_resp *);

/* Server-side wire framing, RFC Hysteria 2 v4. Header state is bounded
 * and never consumes coalesced application bytes. */
#define HY2_MAX_ADDRESS 263u
#define HY2_MAX_PADDING 4096u
#define HY2_MAX_UDP_PAYLOAD 65507u
struct hy2_tcp_req {
    char addr[HY2_MAX_ADDRESS+1];
};
struct hy2_tcp_request_stream {
    struct hy2_tcp_req request;
    uint64_t value,remaining;
    size_t kept;
    unsigned phase,var_have,var_need;
    int result;
};
int hy2_tcp_request_feed(struct hy2_tcp_request_stream *,const uint8_t *,size_t,
                         size_t *consumed,struct hy2_tcp_req *);
size_t hy2_tcp_reply(uint8_t *out,size_t cap,int ok,const char *message,size_t padding);

/* Plan complete UDP messages for both directions. The QUIC frame limit
 * determines fragment size, never the application's UDP datagram size. */
struct hy2_udp_plan {
    uint8_t header[300];
    size_t header_len,chunk,count,length;
};
int hy2_udp_plan_init(struct hy2_udp_plan *,size_t max_frame,uint32_t sid,
                      uint16_t seq,const char *addr,size_t len);
size_t hy2_udp_plan_fragment(const struct hy2_udp_plan *,size_t i,
                              const uint8_t *data,uint8_t *out,size_t cap);

/* ---- UDP ---- */
struct hy2_udp_msg {
    uint32_t sid;
    uint16_t pkt;
    uint8_t  frag, nfrag;
    char     addr[264];         /* «хост:порт» */
    const uint8_t *data;
    size_t   n;
};
/* Заголовок одного сообщения: session id, packet id, frag id/count, адрес. Возвращает длину
 * заголовка (данные пишет вызывающий следом) или 0, если не влезло. */
size_t hy2_udp_header(uint8_t *out, size_t cap, uint32_t sid, uint16_t pkt, uint8_t frag,
                      uint8_t nfrag, const char *addr);

/* Сборка фрагментированных датаграмм UDP от сервера, по одной на packet id.
 *
 * Фрагменты хранятся каждый своим куском по реальной длине (сервер режет по своему MTU), слотов —
 * заявленное nfrag (u8, протокол сам ограничивает его 255). На UDP-поток не более HY2_RASM_MAX
 * незавершённых пакетов; самая старая сборка вытесняется. Срок HY2_RASM_TTL_MS проверяется
 * перед поиском packet id и периодическим hy2_rasm_expire рабочего. *head — список потока.
 * TOTAL_* — module-wide safety ceilings for metadata and retained fragment allocations,
 * not a configured per-runtime/RSS budget. Completed caller-owned packets are excluded. */
#define HY2_RASM_TTL_MS 5000
#define HY2_RASM_MAX 16 /* per UDP flow: incomplete packets; oldest is evicted */
#define HY2_RASM_TOTAL_BYTES (16u*1024u*1024u)
#define HY2_RASM_TOTAL_ENTRIES 1024u
struct hy2_rasm;
uint8_t *tuic_rasm_feed(struct hy2_rasm **,const uint8_t *,size_t,uint64_t,size_t *);
/* Принять фрагмент (m уже разобран hy2_udp_parse, nfrag > 1). Собралась — вернуть блок malloc: pre байт
 * места под заголовок вызывающего, затем *total байт датаграммы; не собралась или брак (число
 * фрагментов, превышение 65507 байт) — NULL. now_ms — монотонные часы для срока. */
uint8_t *hy2_rasm_feed(struct hy2_rasm **head, const struct hy2_udp_msg *m, uint64_t now_ms, size_t pre,
                       size_t *total);
void hy2_rasm_free(struct hy2_rasm **head);
/* Owner-only accounting: local retained allocation bytes, and conservative
 * maximum extra allocations for next feed(pre=0), including completed output
 * overlap. Caller reserves required bytes BEFORE feed, then reconciles local
 * usage and caller-owned output (at least one byte for an empty packet). */
size_t hy2_rasm_local_bytes(const struct hy2_rasm *);
size_t hy2_rasm_required(const struct hy2_rasm *,const struct hy2_udp_msg *);
void hy2_rasm_usage(unsigned *entries,unsigned *bytes); /* atomic diagnostic snapshot */
void hy2_rasm_expire(struct hy2_rasm **head,uint64_t now_ms);
int hy2_udp_parse(const uint8_t *d,size_t n,struct hy2_udp_msg *m);
/* ---- Salamander (extras/obfs эталона) ---- */
#define HY2_SALT 8
/* BLAKE2b с 32-байтным выходом (RFC 7693, без ключа): единственное место, где он нужен. */
void hy2_blake2b256(uint8_t out[32], const uint8_t *in, size_t n);
struct hy2_salamander {
    uint8_t key[128];           /* пароль длиннее обрезается: узел с таким паролем отвергает разбор */
    size_t  keylen;
};
#define HY2_OBFS_PASS_MAX 128
void hy2_salamander_init(struct hy2_salamander *s, const char *password);
/* Датаграмма → в сеть: соль(8) + исходные байты, смешанные с BLAKE2b-256(ключ || соль). dst вмещает
 * n + 8; соль случайная. Возвращает n + 8. */
size_t hy2_salamander_tx(void *user, uint8_t *dst, const uint8_t *src, size_t n);
/* Из сети → датаграмма. dst может совпадать с src. Возвращает n - 8 или 0 (короче соли). */
size_t hy2_salamander_rx(void *user, uint8_t *dst, const uint8_t *src, size_t n);
/* То же с заданной солью — для стенда на векторах. */
size_t hy2_salamander_tx_salt(const struct hy2_salamander *s, const uint8_t salt[HY2_SALT],
                              uint8_t *dst, const uint8_t *src, size_t n);


/* ---- Gecko (extras/obfs/gecko.go эталона) ----
 * Salamander плюс форма: пакеты QUIC с длинным заголовком (рукопожатие) режутся на 2..8 кусков
 * случайной набивки и размера, короткие идут как есть. Кадр (до Salamander): байт 0x80, msgID,
 * (номер куска << 4 | число кусков), длина набивки (2 байта), набивка, кусок. Датаграмма с
 * нулевым старшим битом после снятия Salamander — обычный пакет. */
#define HY2_GECKO_MIN_DEF 512
#define HY2_GECKO_MAX_DEF 1200
#define HY2_GECKO_SLOTS 4
struct hy2_gecko_slot {
    uint8_t used, msgid, total, got;
    uint64_t at_ms;
    uint16_t len[8];
    uint8_t *buf;               /* 8 кусков по 1500 */
};
struct hy2_gecko {
    struct hy2_salamander sm;
    unsigned minp, maxp;        /* размер итоговой датаграммы UDP: наименьший и наибольший */
    uint8_t msgid;
    struct hy2_gecko_slot slot[HY2_GECKO_SLOTS];
};
/* min/max равные нулю — умолчания эталона (512, 1200). -1, если размеры негодны (эталон:
 * 0 < min <= max <= 2048). */
int hy2_gecko_init(struct hy2_gecko *g, const char *password, unsigned minp, unsigned maxp);
void hy2_gecko_free(struct hy2_gecko *g);
/* Швы фильтра QUIC (src/proto/quic/quic.h): отправка — датаграммы выдаёт out; приём — 0, пока
 * пакет не собран, иначе длина собранного в dst. */
int hy2_gecko_tx(void *user, const uint8_t *src, size_t n,
                 void (*out)(void *ctx, const uint8_t *d, size_t n), void *ctx);
size_t hy2_gecko_rx(void *user, uint8_t *dst, const uint8_t *src, size_t n);
/* Process already Salamander-decoded bytes in dst (capacity 12000). */
size_t hy2_gecko_rx_decoded(struct hy2_gecko *g,uint8_t *dst,size_t m);


#endif

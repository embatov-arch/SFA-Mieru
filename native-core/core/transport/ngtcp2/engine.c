//go:build linux && with_ngtcp2 && cgo

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "base.inc"
#include <openssl/pool.h>
#include <strings.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netinet/udp.h>
#include <sys/uio.h>
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif
#include "engine.h"
#include <nghttp3/nghttp3.h>
#include "hy2wire.h"
#include "masque_wire.h"
#include <openssl/crypto.h>
#include <dirent.h>
#include <sys/stat.h>
#include <limits.h>
#include <sys/eventfd.h>
/* Allocation granularity, not a per-stream window. */
#define MQ_REMOTE_PARAMS ngtcp2_conn_get_remote_transport_params2
#define MQ_PATH_PAYLOAD ngtcp2_conn_get_path_max_tx_udp_payload_size2
#define MQ_CHUNK 32768U
#define MQ_PACKET 1452
#define MQ_BATCH 64
#define MQ_AGG_CAP 65536

typedef struct mq_chunk {
    struct mq_chunk *next;
    uint64_t offset;
    size_t cap,len,pos;
    uint8_t data[];
} mq_chunk;
typedef struct mq_stream {
    struct mq_stream *next;
    int closed,failed,read_fin,write_fin,want_fin,uni,abandoned,detached,discard_read,h3;
    int64_t id;
    uint64_t tx_len,tx_sent,tx_acked,rx_offset;
    size_t rx_len;
    /* DoH request memory is charged to the same connection TX budget.
     * Each HTTP request owns its independent response state. */
    uint8_t *doh_request;
    size_t doh_request_len;
    int doh_request_read,doh_status,doh_mime,doh_headers,doh_bad;
    int server_claimed;
    uint8_t *fields;
    size_t fields_len,fields_cap;
    int headers_ready,submitted;
    mq_chunk *tx_head,*tx_tail,*tx_cur,*rx_head,*rx_tail;
} mq_stream;
typedef struct mq_dslab mq_dslab;
/* Only Gecko handshake fragments have variable wire lengths. */
typedef struct mq_gecko_frame {size_t len;uint8_t data[2700];} mq_gecko_frame;
typedef struct mq_datagram {
    struct mq_datagram *next;
    size_t len;
    uint8_t data[MQ_PACKET];
} mq_datagram;
struct mq_dslab {
    mq_dslab *next;
    size_t count;
    mq_datagram slots[];
};
struct mq_engine {
    ngtcp2_conn *conn;
    nghttp3_conn *h3;
    int64_t h3_auth_id;
    int h3_status,h3_udp,h3_done;
    int server,server_auth_pending,server_method,server_path,server_authority,server_bad;
    int server_auth_seen,server_rx_seen;
    uint16_t probes[2];
    uint64_t server_client_rx,server_max_streams,server_brutal_rate;
    char server_auth[1025];
    ngtcp2_cid server_initial_dcid;
    mq_server_slot *server_slot;
    int tuic,insecure,connect_udp;
    SSL_SESSION *ticket;
    int early_auth,early_received;
    int h3_bound,h3_mode,h3_settings_seen,h3_peer_connect,h3_peer_datagram,h3_capsule;
    uint8_t masque_request[64];size_t masque_request_len;int masque_request_read;
    int h3_cc_seen,h3_cc_auto,h3_cc_applied,h3_brutal_debug;
    uint64_t h3_server_rx,h3_client_tx;
    ngtcp2_crypto_conn_ref ref;
    SSL_CTX *ctx;
    SSL *ssl;
    uintptr_t verify_handle;
    int fd,prev_fd,failed;
    uint8_t alpn[256];
    struct sockaddr_storage local,remote;
    struct sockaddr_storage server_tx_peer;
    socklen_t server_tx_peer_len;
    ngtcp2_path path;
    mq_stream *streams,*cursor;
    size_t stream_count;
    unsigned prefer_dgram;
    mq_datagram *tx_dhead,*tx_dtail,*rx_dhead,*rx_dtail,*d_free;
    mq_dslab *d_slabs;
    size_t d_live;
    size_t tx_mem,rx_mem,d_mem,tx_limit,rx_limit,d_limit,rx_credit;
    size_t max_tx_mem,max_rx_mem,max_d_mem,max_streams;
    uint64_t ack_bytes,rx_drops,dgram_id,max_pending;
    uint8_t packet[MQ_AGG_CAP];
    size_t pending_packet,pending_offset,segment;
    int aggregate,gso,gro;
    int salamander;
    struct hy2_salamander sm;
    int gecko;
    struct hy2_gecko gk;
    mq_gecko_frame *gecko_frames;
    size_t gecko_count,gecko_sent,gecko_cap;
    int gecko_error;
    uint64_t tx_calls,tx_packets,gso_calls,gso_packets;
    uint64_t split_calls,gso_fallbacks,rx_calls,rx_packets;
    uint64_t gro_batches,gro_packets,poll_calls,steps;
    uint8_t input[65536];
};
typedef mq_engine mq_probe;
static int mq_server_cid_add(mq_server_slot *,const ngtcp2_cid *);
static void mq_server_cid_remove(mq_server_slot *,const ngtcp2_cid *);
#include "helpers.inc"

static mq_stream *find_stream(mq_engine *p,int64_t id) {
    for(mq_stream *s=p->streams;s;s=s->next)if(s->id==id)return s;
    return NULL;
}
static mq_chunk *chunk_new(size_t *used,size_t limit,size_t minimum) {
    if(*used>limit || limit-*used<=sizeof(mq_chunk))return NULL;
    size_t available=limit-*used-sizeof(mq_chunk);
    if(minimum>available)return NULL;
    size_t cap=minimum>MQ_CHUNK?minimum:MQ_CHUNK;
    if(cap>available)cap=available;
    mq_chunk *b=malloc(sizeof(*b)+cap);
    if(!b)return NULL;
    b->next=NULL;b->offset=0;b->cap=cap;b->len=0;b->pos=0;
    *used+=sizeof(*b)+cap;return b;
}
static void chunk_free(mq_chunk *b,size_t *used) {
    *used-=sizeof(*b)+b->cap;free(b);
}
static void chunk_clear(mq_chunk *b,size_t *used) {
    while(b){mq_chunk *next=b->next;chunk_free(b,used);b=next;}
}
static mq_datagram *dgram_new(mq_engine *p) {
    if(!p->d_free){
        if(p->d_mem>p->d_limit || p->d_limit-p->d_mem<=sizeof(mq_dslab))return NULL;
        size_t count=(p->d_limit-p->d_mem-sizeof(mq_dslab))/sizeof(mq_datagram);
        if(count>MQ_BATCH)count=MQ_BATCH;if(!count)return NULL;
        size_t size=sizeof(mq_dslab)+count*sizeof(mq_datagram);
        mq_dslab *slab=malloc(size);if(!slab)return NULL;
        slab->count=count;slab->next=p->d_slabs;p->d_slabs=slab;
        for(size_t i=0;i<count;i++){slab->slots[i].next=p->d_free;p->d_free=&slab->slots[i];}
        p->d_mem+=size;if(p->d_mem>p->max_d_mem)p->max_d_mem=p->d_mem;
    }
    mq_datagram *d=p->d_free;p->d_free=d->next;d->next=NULL;p->d_live++;return d;
}
static void dgram_push(mq_datagram **head,mq_datagram **tail,mq_datagram *d) {
    d->next=NULL;if(*tail)(*tail)->next=d;else *head=d;*tail=d;
}
static mq_datagram *dgram_pop(mq_datagram **head,mq_datagram **tail) {
    mq_datagram *d=*head;if(d){*head=d->next;if(!*head)*tail=NULL;d->next=NULL;}return d;
}
static void dgram_recycle(mq_engine *p,mq_datagram *d) {
    d->next=p->d_free;p->d_free=d;
    if(--p->d_live==0 && p->d_slabs && p->d_slabs->next){
        /* Retain one batch slab, release a burst's extra memory on drain. */
        mq_dslab *keep=p->d_slabs,*slab=keep->next;keep->next=NULL;
        while(slab){mq_dslab *next=slab->next;p->d_mem-=sizeof(*slab)+slab->count*sizeof(mq_datagram);free(slab);slab=next;}
        p->d_free=NULL;for(size_t i=0;i<keep->count;i++){keep->slots[i].next=p->d_free;p->d_free=&keep->slots[i];}
    }
}
/* HTTP/3 is limited to authentication and its control streams; proxy
 * application streams continue through the existing ngtcp2 engine. */
static int mq_h3_prepare(mq_engine *p);
static int mq_h3_credit(mq_engine *p,int64_t id,size_t len) {
    if (len && ngtcp2_conn_extend_max_stream_offset(p->conn,id,len)!=0) return -1;
    if (len) ngtcp2_conn_extend_max_offset(p->conn,len);
    return 0;
}
static int mq_h3_receive(mq_engine *p,int64_t id,const uint8_t *data,size_t len,int fin) {
    nghttp3_ssize used=nghttp3_conn_read_stream2(p->h3,id,data,len,fin,mq_now());
    if(used<0){fprintf(stderr,"H3_READ_FAILED id=%lld code=%lld %s\n",(long long)id,(long long)used,nghttp3_strerror((int)used));return NGTCP2_ERR_CALLBACK_FAILURE;}
    if(mq_h3_credit(p,id,(size_t)used)!=0)return NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}
static int mq_store_rx(mq_engine *p,mq_stream *s,uint64_t offset,const uint8_t *data,size_t len,int fin);
/* Incoming stream ownership uses the same RX/TX budget as client streams. */
static mq_stream *mq_server_stream(mq_engine *p,int64_t id){
    mq_stream *s=find_stream(p,id);
    if(s)return s;
    if(((id&3)!=0 && !(p->tuic && (id&3)==(p->server?2:3)))||p->tx_mem>p->tx_limit||p->tx_limit-p->tx_mem<sizeof(*s))return NULL;
    s=calloc(1,sizeof(*s));if(!s)return NULL;
    s->id=id;
    if(id&2)s->write_fin=1;
    if(ngtcp2_conn_set_stream_user_data(p->conn,id,s)!=0){free(s);return NULL;}
    s->next=p->streams;p->streams=s;if(!p->cursor)p->cursor=s;
    p->tx_mem+=sizeof(*s);if(p->tx_mem>p->max_tx_mem)p->max_tx_mem=p->tx_mem;
    if(++p->stream_count>p->max_streams)p->max_streams=p->stream_count;
    return s;
}
static int mq_server_stream_open(ngtcp2_conn *conn,int64_t id,void *user){
    (void)conn;mq_engine *p=user;
    return (id&3)==0&&!mq_server_stream(p,id)?NGTCP2_ERR_CALLBACK_FAILURE:0;
}
static int mq_recv_stream(ngtcp2_conn *conn,uint32_t flags,int64_t id,
    uint64_t offset,const uint8_t *data,size_t len,void *user_data,void *stream_user_data) {
    (void)conn;mq_engine *p=user_data;mq_stream *s=stream_user_data;
    if(p->tuic && (id&3)==(p->server?2:3)){
        if(flags&NGTCP2_STREAM_DATA_FLAG_0RTT)p->early_received=1;
        if(!s)s=mq_server_stream(p,id);
        if(!s || offset+len>65804)return NGTCP2_ERR_CALLBACK_FAILURE;
        return mq_store_rx(p,s,offset,data,len,!!(flags&NGTCP2_STREAM_DATA_FLAG_FIN));
    }
    if(p->server&&!p->tuic){
        int fin=!!(flags&NGTCP2_STREAM_DATA_FLAG_FIN);
        if((id&3)==2)return mq_h3_receive(p,id,data,len,fin);
        if((id&3)!=0)return NGTCP2_ERR_CALLBACK_FAILURE;
        if(!s)s=mq_server_stream(p,id);
        if(!s)return NGTCP2_ERR_CALLBACK_FAILURE;
        if(p->h3_mode==5){s->h3=1;return mq_h3_receive(p,id,data,len,fin);}
        if(p->h3_auth_id==-1){p->h3_auth_id=id;s->h3=1;}
        if(id==p->h3_auth_id)return mq_h3_receive(p,id,data,len,fin);
        if(p->h3_done!=1)return NGTCP2_ERR_CALLBACK_FAILURE;
        if(s->discard_read)return 0;
        return mq_store_rx(p,s,offset,data,len,fin);
    }
    if(p->h3 && (id==p->h3_auth_id || (id&3)==3 || ((p->h3_mode==3||p->h3_mode==5) && s && s->h3)))
        return mq_h3_receive(p,id,data,len,!!(flags&NGTCP2_STREAM_DATA_FLAG_FIN));
    if(s && s->discard_read)return 0;
    return mq_store_rx(p,s,offset,data,len,!!(flags&NGTCP2_STREAM_DATA_FLAG_FIN));
}
static int mq_store_rx(mq_engine *p,mq_stream *s,uint64_t offset,const uint8_t *data,size_t len,int fin) {
    if(!s || s->uni || offset!=s->rx_offset || len>SIZE_MAX-s->rx_len)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    size_t room=s->rx_tail?s->rx_tail->cap-s->rx_tail->len:0;
    size_t first=len<room?len:room;
    mq_chunk *b=NULL;
    if(len>first){
        b=chunk_new(&p->rx_mem,p->rx_limit,len-first);
        if(!b){
            for(mq_stream *t=p->streams;t;t=t->next){
                if(t!=s && t->rx_head && !t->rx_len){chunk_clear(t->rx_head,&p->rx_mem);t->rx_head=t->rx_tail=NULL;}
            }
            b=chunk_new(&p->rx_mem,p->rx_limit,len-first);
        }
        if(!b){fprintf(stderr,"RX_MEMORY_PRESSURE=%zu\n",p->rx_mem);return NGTCP2_ERR_CALLBACK_FAILURE;}
    }
    if(first){memcpy(s->rx_tail->data+s->rx_tail->len,data,first);s->rx_tail->len+=first;}
    if(b){memcpy(b->data,data+first,len-first);b->len=len-first;
        if(s->rx_tail)s->rx_tail->next=b;else s->rx_head=b;s->rx_tail=b;}
    s->rx_len+=len;s->rx_offset+=len;
    if(p->rx_mem>p->max_rx_mem)p->max_rx_mem=p->rx_mem;
    if(fin)s->read_fin=1;
    return 0;
}
static int mq_acked(ngtcp2_conn *conn,int64_t id,uint64_t offset,uint64_t len,
    void *user_data,void *stream_user_data) {
    (void)conn;(void)id;mq_engine *p=user_data;mq_stream *s=stream_user_data;
    if(!s || !len)return 0;
    /* Same contiguous ACK ownership rule as the verified window backend. */
    if(offset!=s->tx_acked || offset>s->tx_sent || len>s->tx_sent-offset)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    s->tx_acked=offset+len;p->ack_bytes+=len;
    if(s->h3 && p->h3 && nghttp3_conn_add_ack_offset(p->h3,id,len)!=0) return NGTCP2_ERR_CALLBACK_FAILURE;
    while(s->tx_head && s->tx_head->offset+s->tx_head->len<=s->tx_acked){
        mq_chunk *b=s->tx_head;
        if(!b->next && !s->want_fin){
            b->offset=s->tx_acked;b->len=0;b->pos=0;s->tx_cur=NULL;break;
        }
        s->tx_head=b->next;
        if(s->tx_cur==b)s->tx_cur=b->next;
        if(s->tx_tail==b)s->tx_tail=NULL;
        chunk_free(b,&p->tx_mem);
    }
    return 0;
}
static int mq_stream_closed(ngtcp2_conn *conn, uint32_t flags, int64_t id, uint64_t code,
    void *user_data, void *stream_user_data) {
    (void)conn;
    mq_engine *p=user_data;
    mq_stream *s=stream_user_data;
    if (s) { s->closed=1; s->failed=!!(flags & NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET); }
    if(p->h3 && (id==p->h3_auth_id || (id&3)==(p->server?2:3) || (s && s->h3))) {
        if(id==p->h3_auth_id && (!p->h3_done || (s && s->failed))) p->h3_done=-1;
        int rv=nghttp3_conn_close_stream(p->h3,id,code);
        if(rv!=0 && rv!=NGHTTP3_ERR_STREAM_NOT_FOUND) return NGTCP2_ERR_CALLBACK_FAILURE;
        if(s && !(p->h3_mode==2 && id==p->h3_auth_id) && !((p->h3_mode==3||(p->h3_mode==5&&!p->server)) && !s->uni)) s->detached=1;
    }
    if(p->tuic && (id&3)==(p->server?2:3) && (!s||s->failed||!s->rx_len)){
        if(s){
            if(s->rx_len)ngtcp2_conn_extend_max_offset(conn,s->rx_len);
            chunk_clear(s->rx_head,&p->rx_mem);
            s->rx_head=s->rx_tail=NULL;s->rx_len=0;s->detached=1;
        }
        ngtcp2_conn_extend_max_streams_uni(conn,1);
    }
    if(p->server&&(id&3)==0){
        ngtcp2_conn_extend_max_streams_bidi(p->conn,1);
        if(p->h3)nghttp3_conn_set_max_client_streams_bidi(p->h3,++p->server_max_streams);
        if(s&&!s->server_claimed&&!s->h3){s->detached=1;if(s->rx_len)ngtcp2_conn_extend_max_offset(p->conn,s->rx_len);
            chunk_clear(s->rx_head,&p->rx_mem);s->rx_head=s->rx_tail=NULL;s->rx_len=0;}
    }
    return 0;
}
static int mq_recv_datagram(ngtcp2_conn *conn,uint32_t flags,const uint8_t *data,
    size_t len,void *user_data) {
    (void)conn;(void)flags;mq_engine *p=user_data;
    if(p->tuic&&len==2&&data[0]==5&&data[1]==4)return 0;
    if(p->server&&!p->tuic&&(p->h3_done!=1||!p->h3_udp))return 0;
    mq_datagram *d=len<=MQ_PACKET?dgram_new(p):NULL;
    if(!d){p->rx_drops++;return 0;}
    memcpy(d->data,data,len);d->len=len;dgram_push(&p->rx_dhead,&p->rx_dtail,d);return 0;
}

static int mq_new_ticket(SSL *ssl,SSL_SESSION *ticket){
    ngtcp2_crypto_conn_ref *ref=SSL_get_app_data(ssl);
    mq_engine *p=ref->user_data;
    if(!SSL_SESSION_early_data_capable(ticket))return 0;
    SSL_SESSION_free(p->ticket);
    p->ticket=ticket;
    return 1;
}

static int mq_load_trust(SSL_CTX *ctx, const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    if (!S_ISDIR(st.st_mode)) return SSL_CTX_load_verify_locations(ctx, path, NULL);
    DIR *dir = opendir(path);
    if (!dir) return 0;
    int loaded = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_name[0] == '.') continue;
        size_t len = strlen(path) + strlen(entry->d_name) + 2;
        char *file = malloc(len);
        if (!file) { closedir(dir); return 0; }
        snprintf(file, len, "%s/%s", path, entry->d_name);
        if (stat(file, &st) == 0 && S_ISREG(st.st_mode)) {
            if (SSL_CTX_load_verify_locations(ctx, file, NULL) == 1) loaded = 1;
            else ERR_clear_error();
        }
        free(file);
    }
    closedir(dir);
    return loaded;
}

mq_engine *mq_new_with_mode(int fd, const char *ca_file, const char *hostname, const char *alpn, int cc,const char *password,int gecko,unsigned minp,unsigned maxp,int http3) {
    return mq_new_tls(fd,ca_file,hostname,alpn,cc,password,gecko,minp,maxp,http3,0,0,(mq_options){0});
}
static int mq_apply_options(mq_engine *p, ngtcp2_settings *s,
                            ngtcp2_transport_params *t, const mq_options *o) {
    if(o->idle)t->max_idle_timeout=o->idle;
    if(o->connection>p->rx_credit || o->stream>p->rx_credit)return -1;
    if(o->connection)t->initial_max_data=o->connection;
    if(o->stream){
        t->initial_max_stream_data_bidi_local=o->stream;
        t->initial_max_stream_data_bidi_remote=o->stream;
    }
    if(o->packet>s->max_tx_udp_payload_size)return -1;
    s->no_pmtud=o->fixed;
    if(o->packet && o->fixed){
        s->max_tx_udp_payload_size=o->packet;
        s->no_tx_udp_payload_size_shaping=1;
    }else if(o->packet>1200){
        /* Start discovery at the requested size, then probe up to the
           engine limit. ngtcp2 copies this array during construction. */
        p->probes[0]=o->packet;
        p->probes[1]=s->max_tx_udp_payload_size;
        s->pmtud_probes=p->probes;
        s->pmtud_probeslen=1+(p->probes[0]<p->probes[1]);
    }
    return 0;
}
mq_engine *mq_new_tls(int fd, const char *ca_file, const char *hostname, const char *alpn, int cc,const char *password,int gecko,unsigned minp,unsigned maxp,int http3,int insecure,int browser,mq_options opts) {
    return mq_new_tls_ech(fd,ca_file,hostname,alpn,cc,
        password,gecko,minp,maxp,http3,insecure,browser,
        opts,NULL,0);
}


extern int mq_go_verify(uintptr_t handle, void *ssl);

static enum ssl_verify_result_t mq_custom_verify(
    SSL *ssl, uint8_t *alert) {
    ngtcp2_crypto_conn_ref *ref = SSL_get_app_data(ssl);
    mq_engine *p = ref ? ref->user_data : NULL;
    if (p && p->verify_handle &&
        mq_go_verify(p->verify_handle, ssl) == 1)
        return ssl_verify_ok;
    *alert = SSL_AD_BAD_CERTIFICATE;
    return ssl_verify_invalid;
}

int mq_peer_cert_count(void *ssl) {
    const STACK_OF(CRYPTO_BUFFER) *chain =
        SSL_get0_peer_certificates(ssl);
    return chain ? (int)sk_CRYPTO_BUFFER_num(chain) : 0;
}

const uint8_t *mq_peer_cert(
    void *ssl, int index, size_t *len) {
    const STACK_OF(CRYPTO_BUFFER) *chain =
        SSL_get0_peer_certificates(ssl);
    if (!chain || index < 0 ||
        (size_t)index >= sk_CRYPTO_BUFFER_num(chain))
        return NULL;
    const CRYPTO_BUFFER *cert =
        sk_CRYPTO_BUFFER_value(chain,index);
    *len = CRYPTO_BUFFER_len(cert);
    return CRYPTO_BUFFER_data(cert);
}

int mq_set_verify_handle(mq_engine *p, uintptr_t handle) {
    if (!p || !p->ssl || !handle) return -1;
    p->verify_handle = handle;
    SSL_set_custom_verify(
        p->ssl, SSL_VERIFY_PEER, mq_custom_verify);
    return 0;
}

mq_engine *mq_new_tls_ech(int fd, const char *ca_file, const char *hostname, const char *alpn, int cc,const char *password,int gecko,unsigned minp,unsigned maxp,int http3,int insecure,int browser,mq_options opts,const uint8_t *ech,size_t ech_len) {
    mq_engine *p=calloc(1,sizeof(*p));
    if (!p) return NULL;
    SSL_CTX *ctx=NULL; SSL *ssl=NULL;
    int rv=0; const char *stage="socket";
    p->fd=fd;p->prev_fd=-1;p->insecure=insecure;
    if(password && *password) {
        if(strlen(password)>HY2_OBFS_PASS_MAX)goto done;
        hy2_salamander_init(&p->sm,password);p->salamander=1;
        if(gecko){if(hy2_gecko_init(&p->gk,password,minp,maxp)!=0)goto done;p->gecko=1;}
    } else if(gecko)goto done;
    /* Shared resource budget, not allocated in advance or a rate limiter. */
    size_t budget=384U*1024U*1024U;
    const char *mem=getenv("MQ_MEMORY_BUDGET_MIB");
    if(mem){char *end=NULL;unsigned long long mib=strtoull(mem,&end,10);
        if(!end || *end || mib<16 || mib>SIZE_MAX/(1024U*1024U))goto done;
        budget=(size_t)mib*1024U*1024U;}
    p->tx_limit=budget/2;p->rx_limit=(budget/8)*3;p->d_limit=budget/16;
    /* Reserve space for receive allocation granularity and bookkeeping. */
    p->rx_credit=p->rx_limit/2;
    fprintf(stderr,"MEMORY_BUDGET_BYTES=%zu\nTX_BUDGET_BYTES=%zu\nRX_BUDGET_BYTES=%zu\nDATAGRAM_BUDGET_BYTES=%zu\nRX_AUTOTUNE_MAX=%zu\n",budget,p->tx_limit,p->rx_limit,p->d_limit,p->rx_credit);
    size_t alpn_len=strlen(alpn);
    if (!alpn_len || alpn_len>255 || cc<0 || cc>2) goto done;
    p->alpn[0]=alpn_len; memcpy(p->alpn+1,alpn,alpn_len);
    socklen_t local_len=sizeof(p->local), remote_len=sizeof(p->remote);
    if (getsockname(fd,(struct sockaddr *)&p->local,&local_len)!=0 ||
        getpeername(fd,(struct sockaddr *)&p->remote,&remote_len)!=0) goto done;
    ngtcp2_path path={.local={(struct sockaddr *)&p->local,local_len},
        .remote={(struct sockaddr *)&p->remote,remote_len},.user_data=NULL};
    p->path=path;
#include "init.inc"
    p->ctx=ctx; p->ssl=ssl;
    /* Install the parser before receiving the peer's first 1-RTT packet.
     * TUIC may use ALPN h3 as well; the protocol, not ALPN, selects this. */
    /* 1: Hysteria2; 2: MASQUE; 3: DNS over HTTP/3. */
    p->tuic=http3==4;
    if(p->tuic)http3=0;
    if(http3<0||http3>5)goto done;
    p->h3_mode=http3;
    if(http3){stage="HTTP/3 init";if(mq_h3_prepare(p)!=0)goto done;}
    const char *mode=getenv("MQ_IO");
    if(!mode || strcmp(mode,"scalar")!=0) {
        p->aggregate=1;
        p->gso=!mode || strcmp(mode,"split")!=0;
        int one=1;
        if(p->gso && setsockopt(fd,IPPROTO_UDP,UDP_GRO,&one,sizeof(one))==0)
            p->gro=1;
    }
    fprintf(stderr,"IO_AGGREGATE=%d\nIO_GSO_REQUESTED=%d\nIO_GRO_ENABLED=%d\n",p->aggregate,p->gso,p->gro);
    return p;
done:
    fprintf(stderr,"ENGINE_INIT_FAILED stage=%s rv=%d\n",stage,rv);
    ERR_print_errors_fp(stderr);
    p->ctx=ctx; p->ssl=ssl; p->failed=1;
    mq_free(p); return NULL;
}
mq_engine *mq_new_with_obfs(int fd,const char *ca_file,const char *hostname,const char *alpn,int cc,const char *password,int gecko,unsigned minp,unsigned maxp) {
    return mq_new_with_mode(fd,ca_file,hostname,alpn,cc,password,gecko,minp,maxp,0);
}
mq_engine *mq_new_with_salamander(int fd,const char *ca_file,const char *hostname,const char *alpn,int cc,const char *password) {
    return mq_new_with_obfs(fd,ca_file,hostname,alpn,cc,password,0,0,0);
}
mq_engine *mq_new(int fd,const char *ca_file,const char *hostname,const char *alpn,int cc) {
    return mq_new_with_salamander(fd,ca_file,hostname,alpn,cc,NULL);
}
/* Same logical QUIC path across Hysteria2 port hops, as in Steer.
 * The Go control plane creates/protects the connected UDP sockets.
 * The engine exclusively polls and reads the current and previous socket.
 * Ownership of both descriptors stays with Conn. No packet relay in Go. */
int mq_rotate_socket(mq_engine *p,int fd) {
    if(!p||p->failed||fd<0||fd==p->fd||fd==p->prev_fd)return -1;
    struct sockaddr_storage peer={0};socklen_t n=sizeof(peer);
    if(getpeername(fd,(struct sockaddr*)&peer,&n)!=0||peer.ss_family!=p->remote.ss_family)return -1;
    if(peer.ss_family==AF_INET){
        struct sockaddr_in *a=(void*)&peer,*b=(void*)&p->remote;
        if(a->sin_addr.s_addr!=b->sin_addr.s_addr)return -1;
    }else if(peer.ss_family==AF_INET6){
        struct sockaddr_in6 *a=(void*)&peer,*b=(void*)&p->remote;
        if(memcmp(&a->sin6_addr,&b->sin6_addr,sizeof(a->sin6_addr))||a->sin6_scope_id!=b->sin6_scope_id)return -1;
    }else return -1;
    int type=0;socklen_t tl=sizeof(type);
    if(getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&tl)!=0||type!=SOCK_DGRAM)return -1;
    if(p->gro){int one=1;if(setsockopt(fd,IPPROTO_UDP,UDP_GRO,&one,sizeof(one))!=0)return -1;}
    /* Keep the native receive/send buffer sizing after the dialer has
     * already applied bind, mark, network and socket-protect policy. */
    const int opts[]={SO_RCVBUF,SO_SNDBUF};
    for(size_t i=0;i<sizeof(opts)/sizeof(opts[0]);i++){
        int val=0;socklen_t vl=sizeof(val);
        if(getsockopt(p->fd,SOL_SOCKET,opts[i],&val,&vl)==0&&val>0){
            val/=2;(void)setsockopt(fd,SOL_SOCKET,opts[i],&val,sizeof(val));
        }
    }
    p->prev_fd=p->fd;p->fd=fd;
    return 0;
}
int mq_ready(mq_engine *p) {
    if (!p || p->failed) return -1;
    if (!ngtcp2_conn_get_handshake_completed2(p->conn)) return 0;
    if (!p->server && !p->insecure && SSL_get_verify_result(p->ssl)!=X509_V_OK) return -1;
    const uint8_t *alpn=NULL; unsigned len=0;
    SSL_get0_alpn_selected(p->ssl,&alpn,&len);
    return len==p->alpn[0] && memcmp(alpn,p->alpn+1,len)==0 ? 1 : -1;
}
int mq_export(mq_engine *p,const uint8_t *label,size_t label_len,const uint8_t *context,
    size_t context_len,uint8_t *out,size_t out_len) {
    if (mq_ready(p)!=1) return -1;
    return SSL_export_keying_material(p->ssl,out,out_len,(const char *)label,label_len,context,context_len,1)==1 ? 0 : -1;
}
int64_t mq_open(mq_engine *p,int uni) {
    if(!p->early_auth&&mq_ready(p)!=1)return -1;
    /* Stream count is negotiated by QUIC. No fixed 128-element table. */
    if(p->tx_mem>p->tx_limit || p->tx_limit-p->tx_mem<sizeof(mq_stream))return -1;
    mq_stream *s=calloc(1,sizeof(*s));if(!s)return -1;
    s->uni=uni;
    int rv=uni?ngtcp2_conn_open_uni_stream(p->conn,&s->id,s):ngtcp2_conn_open_bidi_stream(p->conn,&s->id,s);
    if(rv!=0){free(s);return rv;}
    p->tx_mem+=sizeof(*s);if(p->tx_mem>p->max_tx_mem)p->max_tx_mem=p->tx_mem;
    s->next=p->streams;p->streams=s;if(!p->cursor)p->cursor=s;
    if(++p->stream_count>p->max_streams)p->max_streams=p->stream_count;
    return s->id;
}
int mq_write(mq_engine *p,int64_t id,const uint8_t *data,size_t len,int fin) {
    mq_stream *s=find_stream(p,id);
    if(!s || s->closed || s->want_fin || s->write_fin || (!len&&!fin) || len>UINT64_MAX-s->tx_len)return -1;
    size_t room=s->tx_tail?s->tx_tail->cap-s->tx_tail->len:0;
    size_t first=len<room?len:room;
    mq_chunk *b=NULL;
    /* All-or-nothing admission before touching the existing chain. */
    if(len>first){b=chunk_new(&p->tx_mem,p->tx_limit,len-first);if(!b)return 0;}
    if(first){mq_chunk *tail=s->tx_tail;if(!s->tx_cur)s->tx_cur=tail;
        memcpy(tail->data+tail->len,data,first);tail->len+=first;}
    if(b){b->offset=s->tx_len+first;b->len=len-first;memcpy(b->data,data+first,b->len);
        if(s->tx_tail)s->tx_tail->next=b;else s->tx_head=b;s->tx_tail=b;if(!s->tx_cur)s->tx_cur=b;}
    s->tx_len+=len;if(fin)s->want_fin=1;
    uint64_t pending=s->tx_len-s->tx_acked;if(pending>p->max_pending)p->max_pending=pending;
    if(p->tx_mem>p->max_tx_mem)p->max_tx_mem=p->tx_mem;
    return 1;
}
int mq_read(mq_engine *p,int64_t id,uint8_t *data,size_t cap) {
    mq_stream *s=find_stream(p,id);if(!s||s->uni)return -1;if(s->discard_read)return -2;
    size_t len=s->rx_len;if(!len){if(s->failed)return -1;return s->read_fin?-2:s->closed?-1:0;}
    if(len>cap)len=cap;if(len>2147483647U)len=2147483647U;
    size_t copied=0;
    while(copied<len){mq_chunk *b=s->rx_head;size_t n=b->len-b->pos;if(n>len-copied)n=len-copied;
        if(data)memcpy(data+copied,b->data+b->pos,n);b->pos+=n;copied+=n;
        if(b->pos==b->len){
            if(!b->next && !s->read_fin && !s->closed){b->pos=0;b->len=0;}
            else{s->rx_head=b->next;if(s->rx_tail==b)s->rx_tail=NULL;chunk_free(b,&p->rx_mem);}
        }}
    s->rx_len-=len;
    if(len && !s->closed && ngtcp2_conn_extend_max_stream_offset(p->conn,id,len)!=0)return -1;
    if(len)ngtcp2_conn_extend_max_offset(p->conn,len);
    return (int)len;
}
/* Parse from existing native receive chunks. Only consume the response
 * header, not any coalesced application bytes following it. */
int mq_hy2_response(mq_engine *p,int64_t id,struct hy2_tcp_response_stream *state,struct hy2_tcp_resp *out) {
    mq_stream *s=find_stream(p,id);
    if(!s || !state || !out || s->uni || s->discard_read)return -1;
    while(s->rx_len) {
        mq_chunk *b=s->rx_head;
        if(!b || b->len<=b->pos)return -1;
        size_t used=0;
        int rc=hy2_tcp_response_feed(state,b->data+b->pos,b->len-b->pos,&used,out);
        if(used && mq_read(p,id,NULL,used)!=(int)used)return -1;
        if(rc<0)return -1;
        if(rc>0)return out->ok?1:-2;
        if(!used)return -1;
    }
    return (s->read_fin || s->closed || s->failed)?-1:0;
}
static void stream_free(mq_engine *p,mq_stream *s){
    chunk_clear(s->tx_head,&p->tx_mem);chunk_clear(s->rx_head,&p->rx_mem);
    if(s->fields){p->rx_mem-=s->fields_cap;free(s->fields);}
    if(s->doh_request){p->tx_mem-=s->doh_request_len;free(s->doh_request);}
    p->tx_mem-=sizeof(*s);free(s);
}
int mq_release(mq_engine *p,int64_t id){
    mq_stream **link=&p->streams;while(*link && (*link)->id!=id)link=&(*link)->next;
    mq_stream *s=*link;if(!s)return -1;if(!s->closed||s->rx_len)return 0;
    *link=s->next;if(p->cursor==s)p->cursor=s->next?s->next:p->streams;
    p->stream_count--;stream_free(p,s);return 1;
}
size_t mq_max_datagram(mq_engine *p){
    const ngtcp2_transport_params *rp=MQ_REMOTE_PARAMS(p->conn);
    size_t packet=MQ_PATH_PAYLOAD(p->conn);
    if(packet>MQ_PACKET)packet=MQ_PACKET;
    const size_t overhead=1+NGTCP2_MAX_CIDLEN+4+16+1+8;
    if(!rp || packet<=overhead || rp->max_datagram_frame_size<9)return 0;
    size_t max=packet-overhead;
    if(rp->max_datagram_frame_size-9<max)max=rp->max_datagram_frame_size-9;
    return max;
}
int mq_send_datagram(mq_engine *p,const uint8_t *data,size_t len){
    if(!len||len>mq_max_datagram(p))return -1;
    mq_datagram *d=dgram_new(p);if(!d)return 0;
    memcpy(d->data,data,len);d->len=len;dgram_push(&p->tx_dhead,&p->tx_dtail,d);return 1;
}
int mq_tuic_send(mq_engine *p, uint16_t sid, uint16_t seq, const uint8_t *addr, size_t alen, const uint8_t *data, size_t len) {
    if (!p || !addr || !alen || alen > 259 || (!data && len) || len > UINT16_MAX)
        return -1;
    size_t max = mq_max_datagram(p);
    if (max <= 10 + alen || max > MQ_PACKET) return -1;

    // TUIC v5 carries the destination only on fragment zero.
    size_t first = max - 10 - alen, rest = max - 11;
    size_t count = 1 + (len > first ? (len - first + rest - 1) / rest : 0);
    if (count > UINT8_MAX) return -1;

    mq_datagram *head = NULL, *tail = NULL;
    size_t off = 0;
    for (size_t i = 0; i < count; ++i) {
        mq_datagram *d = dgram_new(p);
        if (!d) {
            // A retry must never append a second copy of a partial packet.
            while ((d = dgram_pop(&head, &tail))) dgram_recycle(p, d);
            return 0;
        }
        size_t cap = i ? rest : first;
        size_t n = len - off < cap ? len - off : cap;
        uint8_t *b = d->data;
        b[0] = 5; b[1] = 2;
        b[2] = sid >> 8; b[3] = sid;
        b[4] = seq >> 8; b[5] = seq;
        b[6] = count; b[7] = i;
        b[8] = n >> 8; b[9] = n;
        if (i) b[10] = 0xff;
        else memcpy(b + 10, addr, alen);
        size_t header = max - cap;
        if (n) memcpy(b + header, data + off, n);
        d->len = header + n;
        off += n;
        dgram_push(&head, &tail, d);
    }
    if (p->tx_dtail) p->tx_dtail->next = head;
    else p->tx_dhead = head;
    p->tx_dtail = tail;
    return 1;
}

/* Construct the protocol header directly in the existing native slab.
 * Admission is atomic for all fragments of an original datagram. On
 * resource pressure roll back and let the existing EventConn wait.
 * No Go wire buffer, per-fragment cgo call or duplicate send queue. */
int mq_hy2_send(mq_engine *p,uint32_t sid,uint16_t seq,const char *addr,const uint8_t *data,size_t len) {
    if(!p||(!data&&len)||(p->server&&(p->h3_done!=1||!p->h3_udp)))return -1;
    size_t max=mq_max_datagram(p);
    struct hy2_udp_plan plan;
    if(max>MQ_PACKET||hy2_udp_plan_init(&plan,max,sid,seq,addr,len)!=0)return -1;
    mq_datagram *head=NULL,*tail=NULL;
    for(size_t i=0;i<plan.count;i++){
        mq_datagram *d=dgram_new(p);
        if(!d){while((d=dgram_pop(&head,&tail)))dgram_recycle(p,d);return 0;}
        d->len=hy2_udp_plan_fragment(&plan,i,data,d->data,sizeof(d->data));
        if(!d->len){
            dgram_recycle(p,d);
            while((d=dgram_pop(&head,&tail)))dgram_recycle(p,d);
            return -1;
        }
        dgram_push(&head,&tail,d);
    }
    if(p->tx_dtail)p->tx_dtail->next=head;else p->tx_dhead=head;
    p->tx_dtail=tail;
    return 1;
}
/* HTTP Datagram header and IP payload share the same QUIC slab.
 * No intermediate Go packet allocation and no XQUIC transport dependency. */
int mq_masque_send(mq_engine *p,const uint8_t *ip,size_t len){
    if(!p||p->h3_mode!=2||p->h3_done!=1||(!p->connect_udp&&xqc_h3_ext_masque_validate_ip_packet(ip,len)!=XQC_OK))return -1;
    size_t max=mq_max_datagram(p);
    if(len>xqc_h3_ext_masque_udp_mss(max,(uint64_t)p->h3_auth_id,0))return -1;
    mq_datagram *d=dgram_new(p);if(!d)return 0;
    if(xqc_h3_ext_masque_frame_udp(d->data,sizeof(d->data),&d->len,(uint64_t)p->h3_auth_id,0,ip,len)!=XQC_OK){
        dgram_recycle(p,d);return -1;
    }
    dgram_push(&p->tx_dhead,&p->tx_dtail,d);return 1;
}
int mq_masque_receive(mq_engine *p,uint8_t *ip,size_t cap){
    if(!p||p->h3_mode!=2)return -1;
    while(p->rx_dhead){
        mq_datagram *d=dgram_pop(&p->rx_dhead,&p->rx_dtail);
        uint64_t sid,ctx;const uint8_t *data;size_t len;
        if(xqc_h3_ext_masque_unframe_udp(d->data,d->len,&sid,&ctx,&data,&len)==XQC_OK &&
           sid==(uint64_t)p->h3_auth_id/4 && ctx==0 &&
           (p->connect_udp||xqc_h3_ext_masque_validate_ip_packet(data,len)==XQC_OK)){
            if(cap<len){dgram_recycle(p,d);return -1;}
            if(len)memcpy(ip,data,len);
            dgram_recycle(p,d);
            /* UDP permits a zero-length payload. Reserve zero for EAGAIN. */
            return (int)len+p->connect_udp;
        }
        dgram_recycle(p,d);
    }
    return p->h3_done==1?0:-1;
}
int mq_recv_datagram_out(mq_engine *p,uint8_t *data,size_t cap){
    mq_datagram *d=p->rx_dhead;if(!d)return 0;if(cap<d->len)return -1;
    d=dgram_pop(&p->rx_dhead,&p->rx_dtail);size_t len=d->len;
    memcpy(data,d->data,len);dgram_recycle(p,d);return (int)len;
}
static int would_block(void) {
    return errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR;
}
static int flush_packet(mq_engine *p) {
    if(!p->pending_packet)return 0;
    if(p->gecko_count) {
        struct mmsghdr msgs[MQ_BATCH]={0};
        struct iovec iov[MQ_BATCH];
        size_t count=p->gecko_count-p->gecko_sent;
        if(count>MQ_BATCH)count=MQ_BATCH;
        for(size_t i=0;i<count;i++){
            mq_gecko_frame *f=&p->gecko_frames[p->gecko_sent+i];
            iov[i]=(struct iovec){.iov_base=f->data,.iov_len=f->len};
            msgs[i].msg_hdr.msg_iov=&iov[i];msgs[i].msg_hdr.msg_iovlen=1;
        }
        p->tx_calls++;
        int n=sendmmsg(p->fd,msgs,(unsigned)count,MSG_DONTWAIT);
        if(n<0&&would_block())return 0;
        if(n<=0)return -1;
        for(int i=0;i<n;i++)if(msgs[i].msg_len!=iov[i].iov_len)return -1;
        p->gecko_sent+=(size_t)n;p->tx_packets+=(unsigned)n;p->split_calls++;
        if(p->gecko_sent==p->gecko_count){
            free(p->gecko_frames);p->gecko_frames=NULL;
            p->gecko_cap=p->gecko_count=p->gecko_sent=0;
            p->pending_packet=p->pending_offset=0;
            ngtcp2_conn_update_pkt_tx_time(p->conn,mq_now());
        }
        return 1;
    }
    size_t remain=p->pending_packet-p->pending_offset;
    size_t seg=p->segment;
    if(!remain || !seg)return -1;
    uint8_t *data=p->packet+p->pending_offset;
    if(p->gso && remain>seg && p->pending_offset==0) {
        struct iovec iov={.iov_base=data,.iov_len=remain};
        union {struct cmsghdr align; unsigned char data[CMSG_SPACE(sizeof(uint16_t))];} ctrl={0};
        struct msghdr m={.msg_iov=&iov,.msg_iovlen=1,.msg_control=ctrl.data,.msg_controllen=sizeof(ctrl.data)};
        struct cmsghdr *c=CMSG_FIRSTHDR(&m);
        c->cmsg_level=IPPROTO_UDP;c->cmsg_type=UDP_SEGMENT;c->cmsg_len=CMSG_LEN(sizeof(uint16_t));
        uint16_t val=(uint16_t)seg;memcpy(CMSG_DATA(c),&val,sizeof(val));
        p->tx_calls++;
        ssize_t n=sendmsg(p->fd,&m,MSG_DONTWAIT);
        if(n>=0) {
            if((size_t)n!=remain)return -1;
            uint64_t count=(remain+seg-1)/seg;
            p->gso_calls++;p->gso_packets+=count;p->tx_packets+=count;
            p->pending_offset+=remain;
        } else {
            if(would_block())return 0;
            if(errno!=EINVAL && errno!=EIO && errno!=ENOPROTOOPT && errno!=EOPNOTSUPP && errno!=EMSGSIZE)return -1;
            fprintf(stderr,"GSO_FALLBACK_ERRNO=%d\n",errno);
            p->gso=0;p->gso_fallbacks++;
        }
    }
    if(p->pending_offset<p->pending_packet) {
        remain=p->pending_packet-p->pending_offset;
        data=p->packet+p->pending_offset;
        if(remain<=seg) {
            p->tx_calls++;
            ssize_t n=send(p->fd,data,remain,MSG_DONTWAIT);
            if(n<0 && would_block())return 0;
            if(n<0 || (size_t)n!=remain)return -1;
            p->tx_packets++;p->pending_offset+=remain;
        } else {
            struct mmsghdr msgs[MQ_BATCH]={0};
            struct iovec iov[MQ_BATCH];unsigned count=0;
            for(size_t off=0;off<remain && count<MQ_BATCH;off+=seg) {
                size_t len=remain-off;if(len>seg)len=seg;
                iov[count]=(struct iovec){.iov_base=data+off,.iov_len=len};
                msgs[count].msg_hdr.msg_iov=&iov[count];msgs[count].msg_hdr.msg_iovlen=1;count++;
            }
            p->tx_calls++;
            int n=sendmmsg(p->fd,msgs,count,MSG_DONTWAIT);
            if(n<0 && would_block())return 0;
            if(n<=0)return -1;
            p->split_calls++;p->tx_packets+=(unsigned)n;
            for(int i=0;i<n;i++) {
                if(msgs[i].msg_len!=iov[i].iov_len)return -1;
                p->pending_offset+=msgs[i].msg_len;
            }
        }
    }
    if(p->pending_offset==p->pending_packet) {
        p->pending_packet=0;p->pending_offset=0;
        ngtcp2_conn_update_pkt_tx_time(p->conn,mq_now());
    }
    return 1;
}
static ngtcp2_ssize write_dgram(mq_engine *p,ngtcp2_conn *conn,ngtcp2_path *path,
    ngtcp2_pkt_info *pi,uint8_t *dest,size_t cap,ngtcp2_tstamp now){
    mq_datagram *d=p->tx_dhead;
    // After a PMTU reduction, a stale oversized frame cannot be sent.
    // Drop it rather than wedging every later datagram behind it.
    size_t max=mq_max_datagram(p);
    while(d&&d->len>max){d=dgram_pop(&p->tx_dhead,&p->tx_dtail);dgram_recycle(p,d);d=p->tx_dhead;}
    if(!d)return 0;int accepted=0;
    ngtcp2_ssize n=ngtcp2_conn_write_datagram(conn,path,pi,dest,cap,&accepted,
        NGTCP2_WRITE_DATAGRAM_FLAG_NONE,p->dgram_id,d->data,d->len,now);
    if(accepted){d=dgram_pop(&p->tx_dhead,&p->tx_dtail);dgram_recycle(p,d);p->dgram_id++;}
    return n;
}
static ngtcp2_ssize write_one(ngtcp2_conn *conn,ngtcp2_path *path,
    ngtcp2_pkt_info *pi,uint8_t *dest,size_t cap,ngtcp2_tstamp now,void *user_data){
    mq_engine *p=user_data;ngtcp2_ssize n=0,consumed=-1;
    if(mq_ready(p)==1||p->early_auth){
        int tried=0;
        if(p->prefer_dgram && p->tx_dhead){tried=1;p->prefer_dgram=0;
            n=write_dgram(p,conn,path,pi,dest,cap,now);if(n)return n;}
        for(size_t j=0;j<p->stream_count;j++){
            mq_stream *s=p->cursor?p->cursor:p->streams;if(!s)break;
            p->cursor=s->next?s->next:p->streams;
            if(s->abandoned||s->closed||s->write_fin||(s->tx_sent==s->tx_len&&!s->want_fin))continue;
            mq_chunk *b=s->tx_cur;size_t count=0;const uint8_t *data=NULL;
            if(b){if(s->tx_sent<b->offset || s->tx_sent>b->offset+b->len)return NGTCP2_ERR_CALLBACK_FAILURE;
                size_t pos=s->tx_sent-b->offset;count=b->len-pos;data=b->data+pos;}
            if(!count && s->tx_sent!=s->tx_len)return NGTCP2_ERR_CALLBACK_FAILURE;
            int fin=s->want_fin && count==s->tx_len-s->tx_sent;
            n=ngtcp2_conn_write_stream(conn,path,pi,dest,cap,&consumed,
                fin?NGTCP2_WRITE_STREAM_FLAG_FIN:0,s->id,data,count,now);
            if(n==NGTCP2_ERR_STREAM_DATA_BLOCKED){n=0;continue;}
            if(n>0&&consumed>=0){s->tx_sent+=(uint64_t)consumed;
                if(b&&s->tx_sent==b->offset+b->len)s->tx_cur=b->next;
                if(fin&&(uint64_t)consumed==count)s->write_fin=1;}
            if(n){p->prefer_dgram=1;return n;}
        }
        if(!tried && p->tx_dhead){n=write_dgram(p,conn,path,pi,dest,cap,now);if(n)return n;}
    }
    return ngtcp2_conn_write_pkt(conn,path,pi,dest,cap,now);
}
/* Transform each original QUIC packet independently, before the GSO
 * send. Backward in-place expansion preserves unsent input and avoids
 * a second packet buffer. One RNG call supplies distinct salts for
 * this group. A retry sends the existing encoded bytes unchanged. */
static int mq_salamander_group(mq_engine *p,size_t *total,size_t *seg) {
    if(!p->salamander||!*total)return 0;
    if(!*seg)return -1;
    size_t count=(*total+*seg-1)/ *seg;
    if(count>MQ_BATCH||*total>sizeof(p->packet)-count*HY2_SALT)return -1;
    uint8_t salts[MQ_BATCH*HY2_SALT];
    if(RAND_bytes(salts,count*HY2_SALT)!=1)return -1;
    for(size_t i=count;i>0;i--) {
        size_t k=i-1,off=k* *seg;
        size_t n=*total-off;if(n> *seg)n= *seg;
        if(hy2_salamander_tx_salt(&p->sm,salts+k*HY2_SALT,
             p->packet+off+k*HY2_SALT,p->packet+off,n)!=n+HY2_SALT)return -1;
    }
    *total+=count*HY2_SALT;
    *seg+=HY2_SALT;
    return 0;
}
static void mq_gecko_out(void *ctx,const uint8_t *data,size_t len) {
    mq_engine *p=ctx;
    if(!len||len>sizeof(p->gecko_frames[0].data)||p->gecko_count>=p->gecko_cap){p->gecko_error=1;return;}
    mq_gecko_frame *f=&p->gecko_frames[p->gecko_count++];
    f->len=len;memcpy(f->data,data,len);
}
/* Ordinary short-header packets use the existing in-place Salamander
 * aggregate/GSO path. Long-header packets use the upstream Gecko encoder
 * and a bounded temporary sendmmsg vector; retain it across EAGAIN. */
static int mq_obfs_group(mq_engine *p,size_t *total,size_t *seg) {
    if(!p->gecko||!*total)return mq_salamander_group(p,total,seg);
    if(!*seg)return -1;
    size_t count=(*total+*seg-1)/ *seg;
    if(count>MQ_BATCH)return -1;
    int long_header=0;
    for(size_t i=0;i<count;i++)if(p->packet[i* *seg]&0x80){long_header=1;break;}
    if(!long_header)return mq_salamander_group(p,total,seg);
    p->gecko_cap=count*8;
    p->gecko_frames=calloc(p->gecko_cap,sizeof(*p->gecko_frames));
    if(!p->gecko_frames)return -1;
    p->gecko_count=p->gecko_sent=0;p->gecko_error=0;
    for(size_t i=0;i<count;i++){
        size_t off=i* *seg,n=*total-off;if(n> *seg)n= *seg;
        if(hy2_gecko_tx(&p->gk,p->packet+off,n,mq_gecko_out,p)!=0||p->gecko_error){
            free(p->gecko_frames);p->gecko_frames=NULL;
            p->gecko_count=p->gecko_cap=0;return -1;
        }
    }
    return p->gecko_count?0:-1;
}
static int build_packet(mq_engine *p) {
    uint64_t now=mq_now();
    ngtcp2_pkt_info pi={0};
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_ssize n;
    size_t segment=0;
    if(p->aggregate) {
        size_t cap=ngtcp2_conn_get_send_quantum2(p->conn);
        if(cap<MQ_PACKET)cap=MQ_PACKET;
        size_t bound=p->salamander?65535-MQ_BATCH*HY2_SALT:sizeof(p->packet);
        if(cap>bound)cap=bound;
        n=ngtcp2_conn_write_aggregate_pkt2(p->conn,&ps.path,&pi,
            p->packet,cap,&segment,write_one,MQ_BATCH,now);
    } else {
        n=write_one(p->conn,&ps.path,&pi,p->packet,MQ_PACKET,now,p);
        if(n>0)segment=(size_t)n;
    }
    if(n<0)return (int)n;
    if(n>0 && (!segment || segment>MQ_PACKET || (size_t)n>sizeof(p->packet)))
        return NGTCP2_ERR_CALLBACK_FAILURE;
    if(n>0&&p->server){
        /* Use the path selected by QUIC, including validation packets.
         * Never route application traffic merely by the last received UDP source. */
        if(!ps.path.remote.addr||!ps.path.remote.addrlen||ps.path.remote.addrlen>sizeof(p->server_tx_peer))return NGTCP2_ERR_CALLBACK_FAILURE;
        memset(&p->server_tx_peer,0,sizeof(p->server_tx_peer));
        memcpy(&p->server_tx_peer,ps.path.remote.addr,ps.path.remote.addrlen);
        p->server_tx_peer_len=ps.path.remote.addrlen;
    }
    size_t total=(size_t)n;
    if(mq_obfs_group(p,&total,&segment)!=0)return NGTCP2_ERR_CALLBACK_FAILURE;
    p->pending_packet=total;
    p->pending_offset=0;p->segment=segment;
    return n>0;
}
 #include "h3.inc"
#include "server.inc"
#include "server_listener.inc"
#include "tuic.inc"
#include "http3.inc"
int mq_step(mq_engine *p,int wait_ms) {
    if(!p || p->failed || p->server)return -1;
    p->steps++;
    int progress=0,rv=0;
    for(unsigned sockidx=0;sockidx<2;sockidx++) {
    int rxfd=sockidx?p->prev_fd:p->fd;
    if(rxfd<0)continue;
    for(unsigned i=0;i<64;i++) {
        struct iovec iov={.iov_base=p->input,.iov_len=sizeof(p->input)};
        union {struct cmsghdr align; unsigned char data[CMSG_SPACE(sizeof(int))];} ctrl={0};
        struct msghdr m={.msg_iov=&iov,.msg_iovlen=1,.msg_control=ctrl.data,.msg_controllen=sizeof(ctrl.data)};
        p->rx_calls++;
        ssize_t n=recvmsg(rxfd,&m,MSG_DONTWAIT);
        if(n<0){
            if(errno==EAGAIN||errno==EWOULDBLOCK)break;
            if(errno==EINTR||errno==EMSGSIZE)continue;
            /* ICMP from the retired socket cannot kill the live path. */
            if(sockidx)break;
            goto fail;
        }
        if(!n)continue;
        if(m.msg_flags&(MSG_TRUNC|MSG_CTRUNC)){rv=NGTCP2_ERR_CALLBACK_FAILURE;goto fail;}
        size_t seg=(size_t)n;
        for(struct cmsghdr *c=CMSG_FIRSTHDR(&m);c;c=CMSG_NXTHDR(&m,c)) {
            if(c->cmsg_level==IPPROTO_UDP && c->cmsg_type==UDP_GRO) {
                int val=0;
                if(c->cmsg_len<CMSG_LEN(sizeof(val))){rv=NGTCP2_ERR_CALLBACK_FAILURE;goto fail;}
                memcpy(&val,CMSG_DATA(c),sizeof(val));
                if(val<=0 || val>n){rv=NGTCP2_ERR_CALLBACK_FAILURE;goto fail;}
                seg=(size_t)val;
            }
        }
        if(seg<(size_t)n){p->gro_batches++;p->gro_packets+=((size_t)n+seg-1)/seg;}
        for(size_t off=0;off<(size_t)n;off+=seg) {
            size_t len=(size_t)n-off;if(len>seg)len=seg;
            ngtcp2_pkt_info pi={0};
            uint8_t gecko_decoded[8*1500];
            uint8_t *data=p->input+off;
            if(p->gecko){len=hy2_gecko_rx(&p->gk,gecko_decoded,data,len);data=gecko_decoded;if(!len)continue;}
            else if(p->salamander){len=hy2_salamander_rx(&p->sm,data,data,len);if(!len)continue;}
            rv=ngtcp2_conn_read_pkt(p->conn,&p->path,&pi,data,len,mq_now());
            if(rv!=0)goto fail;
            p->rx_packets++;progress=1;
        }
    }
    }
    uint64_t now=mq_now();
    if(ngtcp2_conn_get_expiry2(p->conn)<=now){rv=ngtcp2_conn_handle_expiry(p->conn,now);if(rv!=0)goto fail;}
    if(mq_ready(p)<0)goto fail;
    if(p->h3){rv=mq_h3_pump(p);if(rv<0)goto fail;if(rv>0)progress=1;}
    for(unsigned i=0;i<64;i++) {
        if(!p->pending_packet){rv=build_packet(p);if(rv<0)goto fail;if(!rv)break;}
        rv=flush_packet(p);if(rv<0)goto fail;if(!rv)break;progress=1;
    }
    if(!progress && wait_ms>0) {
        now=mq_now();uint64_t expiry=ngtcp2_conn_get_expiry2(p->conn);
        uint64_t delay=expiry>now?expiry-now:0;uint64_t ms=delay/1000000+!!(delay%1000000);
        if(ms<(uint64_t)wait_ms)wait_ms=(int)ms;
        struct pollfd fds[2]={{.fd=p->fd,.events=POLLIN|(p->pending_packet?POLLOUT:0)},{.fd=p->prev_fd,.events=POLLIN}};
        p->poll_calls++;
        if(poll(fds,2,wait_ms)<0 && errno!=EINTR)goto fail;
    }
    for(mq_stream *t=p->streams,*next;t;t=next){
        next=t->next;
        if((t->abandoned||t->detached)&&t->closed&&!t->rx_len){
            if(mq_release(p,t->id)==1)progress=1;
        }
    }
    return progress;
fail:
    fprintf(stderr,"ENGINE_STEP_FAILED=%d %s\n",rv,ngtcp2_strerror(rv));
    if(p->conn && rv==NGTCP2_ERR_DRAINING){
        const ngtcp2_ccerr *err=ngtcp2_conn_get_ccerr2(p->conn);
        if(err)fprintf(stderr,"QUIC_PEER_CLOSE type=%d code=0x%llx frame=0x%llx reason=%.*s\n",(int)err->type,(unsigned long long)err->error_code,(unsigned long long)err->frame_type,(int)err->reasonlen,err->reason?(const char*)err->reason:"");
    }
    if(p->h3)fprintf(stderr,"H3_AUTH_STATUS=%d DONE=%d\n",p->h3_status,p->h3_done);
    p->failed=1;return -1;
}
uint64_t mq_ack_bytes(mq_engine *p){return p->ack_bytes;}
uint64_t mq_max_pending(mq_engine *p){return p->max_pending;}
uint64_t mq_rx_drops(mq_engine *p){return p->rx_drops;}
void mq_free(mq_engine *p) {
    if(!p)return;
    if(getenv("MQ_IO_REPORT")) {
        fprintf(stderr,"TX_SYSCALLS=%llu\nTX_PACKETS=%llu\nGSO_CALLS=%llu\nGSO_PACKETS=%llu\nSPLIT_CALLS=%llu\nGSO_FALLBACKS=%llu\nRX_SYSCALLS=%llu\nRX_PACKETS=%llu\nGRO_BATCHES=%llu\nGRO_PACKETS=%llu\nPOLL_CALLS=%llu\nENGINE_STEPS=%llu\n",
            (unsigned long long)p->tx_calls,(unsigned long long)p->tx_packets,
            (unsigned long long)p->gso_calls,(unsigned long long)p->gso_packets,
            (unsigned long long)p->split_calls,(unsigned long long)p->gso_fallbacks,
            (unsigned long long)p->rx_calls,(unsigned long long)p->rx_packets,
            (unsigned long long)p->gro_batches,(unsigned long long)p->gro_packets,
            (unsigned long long)p->poll_calls,(unsigned long long)p->steps);
    }
    if(p->conn){
        if(!p->failed&&!p->server){ngtcp2_ccerr e;ngtcp2_ccerr_default(&e);
            ngtcp2_ssize n=ngtcp2_conn_write_connection_close(p->conn,NULL,NULL,p->packet,MQ_PACKET,&e,mq_now());
            if(n>0 && !p->gecko_count){
                size_t total=(size_t)n,seg=total;
                if(mq_obfs_group(p,&total,&seg)==0){
                    p->pending_packet=total;p->pending_offset=0;p->segment=seg;
                    (void)flush_packet(p);
                }
            }}
        ngtcp2_conn_del(p->conn);
    }
    fprintf(stderr,"PEAK_TX_ALLOC_BYTES=%zu\nPEAK_RX_ALLOC_BYTES=%zu\nPEAK_DATAGRAM_ALLOC_BYTES=%zu\nPEAK_STREAM_COUNT=%zu\n",p->max_tx_mem,p->max_rx_mem,p->max_d_mem,p->max_streams);
    if(p->h3)nghttp3_conn_del(p->h3);
    while(p->streams){mq_stream *s=p->streams;p->streams=s->next;stream_free(p,s);}
    while(p->d_slabs){mq_dslab *slab=p->d_slabs;p->d_slabs=slab->next;free(slab);}
    if(p->ticket)SSL_SESSION_free(p->ticket);
    if(p->ssl)SSL_free(p->ssl);if(p->ctx)SSL_CTX_free(p->ctx);
    free(p->gecko_frames);hy2_gecko_free(&p->gk);
    OPENSSL_cleanse(&p->server_auth,sizeof(p->server_auth));OPENSSL_cleanse(&p->gk,sizeof(p->gk));OPENSSL_cleanse(&p->sm,sizeof(p->sm));free(p);
}

/* Called under the Go connection mutex. No allocation or pacing duplication. */
int mq_wait_state(mq_engine *p,int *want_write){
    *want_write=!!p->pending_packet;
    uint64_t expiry=ngtcp2_conn_get_expiry2(p->conn),now=mq_now();
    p->poll_calls++;
    if(expiry==UINT64_MAX)return -1;
    if(expiry<=now)return 0;
    uint64_t d=expiry-now,ms=d/1000000+!!(d%1000000);
    return ms>INT_MAX?INT_MAX:(int)ms;
}
int mq_wake_new(void){return eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);}
void mq_wake_close(int fd){close(fd);}
int mq_wake_signal(int fd){
    uint64_t one=1;ssize_t n;
    do{n=write(fd,&one,sizeof(one));}while(n<0&&errno==EINTR);
    return n==sizeof(one)||(n<0&&errno==EAGAIN)?0:-1;
}
/* This function owns no engine pointer and is safe outside the Go mutex. */
int mq_poll_fds_with_previous(int sock,int previous,int wake,int want_write,int timeout){
    struct pollfd fds[3]={{.fd=sock,.events=POLLIN|(want_write?POLLOUT:0)},
                         {.fd=wake,.events=POLLIN},{.fd=previous,.events=POLLIN}};
    int n=poll(fds,3,timeout);
    if(n<0)return errno==EINTR?0:-1;
    if(fds[0].revents&POLLNVAL || fds[1].revents&(POLLNVAL|POLLERR|POLLHUP))return -1;
    if(fds[1].revents&POLLIN){uint64_t v;ssize_t r;do{r=read(wake,&v,sizeof(v));}while(r<0&&errno==EINTR);}
    return 0;
}
int mq_poll_fds(int sock,int wake,int want_write,int timeout){return mq_poll_fds_with_previous(sock,-1,wake,want_write,timeout);}
/* Partial admission is bounded only by the existing shared memory budget. */
int64_t mq_write_some(mq_engine *p,int64_t id,const uint8_t *data,size_t len,int fin){
    mq_stream *s=find_stream(p,id);
    if(!s||s->closed||s->abandoned||s->want_fin||s->write_fin)return -1;
    if(!len)return fin?mq_write(p,id,data,0,1):0;
    size_t room=s->tx_tail?s->tx_tail->cap-s->tx_tail->len:0;
    size_t available=p->tx_limit>p->tx_mem?p->tx_limit-p->tx_mem:0;
    available=available>sizeof(mq_chunk)?available-sizeof(mq_chunk):0;
    size_t n=len;
    if(n>room+available)n=room+available;
    if(!n)return 0;
    int rv=mq_write(p,id,data,n,fin&&n==len);
    return rv==1?(int64_t)n:rv;
}
int mq_abort(mq_engine *p,int64_t id,uint64_t code){
    mq_stream *s=find_stream(p,id);
    if(!s)return 0;
    if(s->abandoned)return 0;
    if(!s->closed){
        int rv=ngtcp2_conn_shutdown_stream(p->conn,0,id,code);
        if(rv!=0)return rv;
    }
    s->abandoned=1;
    /* These bytes were delivered to our receive buffer, but not yet consumed. */
    if(s->rx_len)ngtcp2_conn_extend_max_offset(p->conn,s->rx_len);
    chunk_clear(s->rx_head,&p->rx_mem);s->rx_head=s->rx_tail=NULL;s->rx_len=0;
    if(s->closed)mq_release(p,id);
    return 0;
}

/* Graceful detach: FIN is scheduled after admitted writes; receive data is
 * discarded; buffers remain owned by ngtcp2 until its close callback. */
int mq_stop_read(mq_engine *p,int64_t id){
    mq_stream *s=find_stream(p,id);
    if(!s||s->discard_read)return 0;
    if(!s->closed&&!s->uni&&!s->read_fin){
        int rv=ngtcp2_conn_shutdown_stream_read(p->conn,0,id,0);
        if(rv!=0)return rv;
    }
    s->discard_read=1;
    if(s->rx_len)ngtcp2_conn_extend_max_offset(p->conn,s->rx_len);
    chunk_clear(s->rx_head,&p->rx_mem);s->rx_head=s->rx_tail=NULL;s->rx_len=0;
    return 0;
}
int mq_finish(mq_engine *p,int64_t id){
    mq_stream *s=find_stream(p,id);if(!s)return 0;
    int rv=mq_stop_read(p,id);if(rv!=0)return rv;
    s->detached=1;
    if(!s->write_fin)s->want_fin=1;
    if(s->closed)mq_release(p,id);
    return 0;
}

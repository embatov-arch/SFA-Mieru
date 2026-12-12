//go:build with_ngtcp2 && cgo

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "base.inc"
#include <netinet/in.h>
#include <netinet/udp.h>
#include <sys/uio.h>
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif
#include "engine.h"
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
    int closed,failed,read_fin,write_fin,want_fin,uni,abandoned,detached,discard_read;
    int64_t id;
    uint64_t tx_len,tx_sent,tx_acked,rx_offset;
    size_t rx_len;
    mq_chunk *tx_head,*tx_tail,*tx_cur,*rx_head,*rx_tail;
} mq_stream;
typedef struct mq_dslab mq_dslab;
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
    ngtcp2_crypto_conn_ref ref;
    SSL_CTX *ctx;
    SSL *ssl;
    int fd,failed;
    uint8_t alpn[256];
    struct sockaddr_storage local,remote;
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
    uint64_t tx_calls,tx_packets,gso_calls,gso_packets;
    uint64_t split_calls,gso_fallbacks,rx_calls,rx_packets;
    uint64_t gro_batches,gro_packets,poll_calls,steps;
    uint8_t input[65536];
};
typedef mq_engine mq_probe;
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
static int mq_recv_stream(ngtcp2_conn *conn,uint32_t flags,int64_t id,
    uint64_t offset,const uint8_t *data,size_t len,void *user_data,void *stream_user_data) {
    (void)conn;(void)id;mq_engine *p=user_data;mq_stream *s=stream_user_data;
    if(s && s->discard_read)return 0;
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
    if(flags&NGTCP2_STREAM_DATA_FLAG_FIN)s->read_fin=1;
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
    (void)conn; (void)id; (void)code; (void)user_data;
    mq_stream *s=stream_user_data;
    if (s) { s->closed=1; s->failed=!!(flags & NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET); }
    return 0;
}
static int mq_recv_datagram(ngtcp2_conn *conn,uint32_t flags,const uint8_t *data,
    size_t len,void *user_data) {
    (void)conn;(void)flags;mq_engine *p=user_data;
    mq_datagram *d=len<=MQ_PACKET?dgram_new(p):NULL;
    if(!d){p->rx_drops++;return 0;}
    memcpy(d->data,data,len);d->len=len;dgram_push(&p->rx_dhead,&p->rx_dtail,d);return 0;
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

mq_engine *mq_new(int fd, const char *ca_file, const char *hostname, const char *alpn, int cc) {
    mq_engine *p=calloc(1,sizeof(*p));
    if (!p) return NULL;
    SSL_CTX *ctx=NULL; SSL *ssl=NULL;
    int rv=0; const char *stage="socket";
    p->fd=fd;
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
int mq_ready(mq_engine *p) {
    if (!p || p->failed) return -1;
    if (!ngtcp2_conn_get_handshake_completed2(p->conn)) return 0;
    if (SSL_get_verify_result(p->ssl)!=X509_V_OK) return -1;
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
    if(mq_ready(p)!=1)return -1;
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
        memcpy(data+copied,b->data+b->pos,n);b->pos+=n;copied+=n;
        if(b->pos==b->len){
            if(!b->next && !s->read_fin && !s->closed){b->pos=0;b->len=0;}
            else{s->rx_head=b->next;if(s->rx_tail==b)s->rx_tail=NULL;chunk_free(b,&p->rx_mem);}
        }}
    s->rx_len-=len;
    if(len && !s->closed && ngtcp2_conn_extend_max_stream_offset(p->conn,id,len)!=0)return -1;
    if(len)ngtcp2_conn_extend_max_offset(p->conn,len);
    return (int)len;
}
static void stream_free(mq_engine *p,mq_stream *s){
    chunk_clear(s->tx_head,&p->tx_mem);chunk_clear(s->rx_head,&p->rx_mem);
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
    mq_datagram *d=p->tx_dhead;if(!d)return 0;int accepted=0;
    ngtcp2_ssize n=ngtcp2_conn_write_datagram(conn,path,pi,dest,cap,&accepted,
        NGTCP2_WRITE_DATAGRAM_FLAG_NONE,p->dgram_id,d->data,d->len,now);
    if(accepted){d=dgram_pop(&p->tx_dhead,&p->tx_dtail);dgram_recycle(p,d);p->dgram_id++;}
    return n;
}
static ngtcp2_ssize write_one(ngtcp2_conn *conn,ngtcp2_path *path,
    ngtcp2_pkt_info *pi,uint8_t *dest,size_t cap,ngtcp2_tstamp now,void *user_data){
    mq_engine *p=user_data;ngtcp2_ssize n=0,consumed=-1;
    if(mq_ready(p)==1){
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
        if(cap>sizeof(p->packet))cap=sizeof(p->packet);
        n=ngtcp2_conn_write_aggregate_pkt2(p->conn,&ps.path,&pi,
            p->packet,cap,&segment,write_one,MQ_BATCH,now);
    } else {
        n=write_one(p->conn,&ps.path,&pi,p->packet,MQ_PACKET,now,p);
        if(n>0)segment=(size_t)n;
    }
    if(n<0)return (int)n;
    if(n>0 && (!segment || segment>MQ_PACKET || (size_t)n>sizeof(p->packet)))
        return NGTCP2_ERR_CALLBACK_FAILURE;
    p->pending_packet=(size_t)n;
    p->pending_offset=0;p->segment=segment;
    return n>0;
}
int mq_step(mq_engine *p,int wait_ms) {
    if(!p || p->failed)return -1;
    p->steps++;
    int progress=0,rv=0;
    for(unsigned i=0;i<64;i++) {
        struct iovec iov={.iov_base=p->input,.iov_len=sizeof(p->input)};
        union {struct cmsghdr align; unsigned char data[CMSG_SPACE(sizeof(int))];} ctrl={0};
        struct msghdr m={.msg_iov=&iov,.msg_iovlen=1,.msg_control=ctrl.data,.msg_controllen=sizeof(ctrl.data)};
        p->rx_calls++;
        ssize_t n=recvmsg(p->fd,&m,MSG_DONTWAIT);
        if(n<0){if(errno==EAGAIN || errno==EWOULDBLOCK)break;if(errno==EINTR)continue;goto fail;}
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
            rv=ngtcp2_conn_read_pkt(p->conn,&p->path,&pi,p->input+off,len,mq_now());
            if(rv!=0)goto fail;
            p->rx_packets++;progress=1;
        }
    }
    uint64_t now=mq_now();
    if(ngtcp2_conn_get_expiry2(p->conn)<=now){rv=ngtcp2_conn_handle_expiry(p->conn,now);if(rv!=0)goto fail;}
    if(mq_ready(p)<0)goto fail;
    for(unsigned i=0;i<64;i++) {
        if(!p->pending_packet){rv=build_packet(p);if(rv<0)goto fail;if(!rv)break;}
        rv=flush_packet(p);if(rv<0)goto fail;if(!rv)break;progress=1;
    }
    if(!progress && wait_ms>0) {
        now=mq_now();uint64_t expiry=ngtcp2_conn_get_expiry2(p->conn);
        uint64_t delay=expiry>now?expiry-now:0;uint64_t ms=delay/1000000+!!(delay%1000000);
        if(ms<(uint64_t)wait_ms)wait_ms=(int)ms;
        struct pollfd fd={.fd=p->fd,.events=POLLIN|(p->pending_packet?POLLOUT:0)};
        p->poll_calls++;
        if(poll(&fd,1,wait_ms)<0 && errno!=EINTR)goto fail;
    }
    for(mq_stream *t=p->streams,*next;t;t=next){
        next=t->next;
        if((t->abandoned||t->detached)&&t->closed&&!t->rx_len){
            if(mq_release(p,t->id)==1)progress=1;
        }
    }
    return progress;
fail:
    fprintf(stderr,"ENGINE_STEP_FAILED=%d %s\n",rv,ngtcp2_strerror(rv));p->failed=1;return -1;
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
        if(!p->failed){ngtcp2_ccerr e;ngtcp2_ccerr_default(&e);
            ngtcp2_ssize n=ngtcp2_conn_write_connection_close(p->conn,NULL,NULL,p->packet,MQ_PACKET,&e,mq_now());
            if(n>0)send(p->fd,p->packet,n,MSG_DONTWAIT);}
        ngtcp2_conn_del(p->conn);
    }
    fprintf(stderr,"PEAK_TX_ALLOC_BYTES=%zu\nPEAK_RX_ALLOC_BYTES=%zu\nPEAK_DATAGRAM_ALLOC_BYTES=%zu\nPEAK_STREAM_COUNT=%zu\n",p->max_tx_mem,p->max_rx_mem,p->max_d_mem,p->max_streams);
    while(p->streams){mq_stream *s=p->streams;p->streams=s->next;stream_free(p,s);}
    while(p->d_slabs){mq_dslab *slab=p->d_slabs;p->d_slabs=slab->next;free(slab);}
    if(p->ssl)SSL_free(p->ssl);if(p->ctx)SSL_CTX_free(p->ctx);free(p);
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
int mq_poll_fds(int sock,int wake,int want_write,int timeout){
    struct pollfd fds[2]={{.fd=sock,.events=POLLIN|(want_write?POLLOUT:0)},
                         {.fd=wake,.events=POLLIN}};
    int n=poll(fds,2,timeout);
    if(n<0)return errno==EINTR?0:-1;
    if(fds[0].revents&POLLNVAL || fds[1].revents&(POLLNVAL|POLLERR|POLLHUP))return -1;
    if(fds[1].revents&POLLIN){uint64_t v;ssize_t r;do{r=read(wake,&v,sizeof(v));}while(r<0&&errno==EINTR);}
    return 0;
}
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

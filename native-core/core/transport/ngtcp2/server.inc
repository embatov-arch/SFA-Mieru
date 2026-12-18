/* Native QUIC server session on the common engine.
 * UDP socket ownership and CID dispatch belong to one external listener.
 * No sing-quic, extra per-peer UDP socket, or alternative QUIC scheduler.
 * Listener supplies obfuscation and CID dispatch; ngtcp2 validates changed
 * peer paths. Static TLS files; live certificate reload and panel routing
 * remain adapter responsibilities. */
#define MQ_SERVER_CID_LEN 12
struct mq_server_tls {mq_options opts; SSL_CTX *ctx; int tuic,cc,early,http3; uint8_t alpn[256];};

static int mq_server_alpn(SSL *ssl,const unsigned char **out,unsigned char *outlen,
                           const unsigned char *in,unsigned int len,void *arg){
    (void)ssl;mq_server_tls *tls=arg;
    for(unsigned int i=0;i<len;){
        unsigned int n=in[i++];if(!n||n>len-i)return SSL_TLSEXT_ERR_ALERT_FATAL;
        if(n==tls->alpn[0]&&!memcmp(in+i,tls->alpn+1,n)){*out=in+i;*outlen=n;return SSL_TLSEXT_ERR_OK;}
        i+=n;
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}
mq_server_tls *mq_server_tls_new(const char *cert,const char *key){
    if(!cert||!key)return NULL;
    mq_server_tls *t=calloc(1,sizeof(*t));if(!t)return NULL;
    t->ctx=SSL_CTX_new(TLS_server_method());
    if(!t->ctx||ngtcp2_crypto_boringssl_configure_server_context(t->ctx)!=0||
       ((*cert || *key) &&
        (SSL_CTX_use_certificate_chain_file(t->ctx,cert)!=1||
         SSL_CTX_use_PrivateKey_file(t->ctx,key,SSL_FILETYPE_PEM)!=1||
         SSL_CTX_check_private_key(t->ctx)!=1))){mq_server_tls_free(t);return NULL;}
    memcpy(t->alpn,"\002h3",3);t->cc=2;
    SSL_CTX_set_alpn_select_cb(t->ctx,mq_server_alpn,t);
    return t;
}
void mq_server_tls_free(mq_server_tls *t){if(t){if(t->ctx)SSL_CTX_free(t->ctx);free(t);}}
extern int mq_go_server_certificate(uintptr_t, void *, char *);

static int mq_server_cert_cb(SSL *ssl, void *arg) {
    return mq_go_server_certificate(
        (uintptr_t)arg, ssl,
        (char *)SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name));
}

int mq_server_install_cert(void *ptr,
    const uint8_t *chain, size_t chain_len,
    const uint8_t *key, size_t key_len) {
    SSL *ssl = ptr;
    BIO *bio = BIO_new_mem_buf(chain, (int)chain_len);
    BIO *kb = BIO_new_mem_buf(key, (int)key_len);
    X509 *leaf = NULL, *extra = NULL;
    EVP_PKEY *pk = NULL;
    int ok = 0;
    if (!bio || !kb) goto done;
    leaf = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    pk = PEM_read_bio_PrivateKey(kb, NULL, NULL, NULL);
    if (!leaf || !pk) goto done;
    if (!SSL_use_certificate(ssl, leaf) ||
        !SSL_use_PrivateKey(ssl, pk) ||
        !SSL_check_private_key(ssl)) goto done;
    if (!SSL_clear_chain_certs(ssl)) goto done;
    while ((extra = PEM_read_bio_X509(bio, NULL, NULL, NULL))) {
        int added = SSL_add1_chain_cert(ssl, extra);
        X509_free(extra);
        if (!added) goto done;
    }
    ERR_clear_error();
    ok = 1;
done:
    X509_free(leaf);
    EVP_PKEY_free(pk);
    BIO_free(bio);
    BIO_free(kb);
    return ok;
}

static socklen_t mq_server_sockaddr(struct sockaddr_storage *s,const struct mq_server_addr *a){
    memset(s,0,sizeof(*s));if(!a)return 0;
    if(a->family==4){struct sockaddr_in *v=(void*)s;v->sin_family=AF_INET;v->sin_port=htons(a->port);
        memcpy(&v->sin_addr,a->ip,4);return sizeof(*v);}
    if(a->family==6){struct sockaddr_in6 *v=(void*)s;v->sin6_family=AF_INET6;v->sin6_port=htons(a->port);
        memcpy(&v->sin6_addr,a->ip,16);v->sin6_scope_id=a->scope;return sizeof(*v);}
    return 0;
}
static int mq_server_retire_cid(ngtcp2_conn *conn,const ngtcp2_cid *cid,void *user){
    (void)conn;mq_engine *p=user;
    if(p->server_slot)mq_server_cid_remove(p->server_slot,cid);
    return 0;
}
mq_engine *mq_server_accept(mq_server_tls *tls,const struct mq_server_addr *local,
    const struct mq_server_addr *peer,const uint8_t *initial,size_t len,size_t budget){
    if(!tls||!tls->ctx||!initial||len<1200||budget<16U*1024U*1024U)return NULL;
    ngtcp2_pkt_hd hd;
    if(ngtcp2_accept(&hd,initial,len)!=0||hd.type!=NGTCP2_PKT_INITIAL||hd.version!=NGTCP2_PROTO_VER_V1)return NULL;
    mq_engine *p=calloc(1,sizeof(*p));if(!p)return NULL;
    p->server=1;p->fd=p->prev_fd=-1;p->h3_mode=1;p->server_max_streams=tls->opts.streams?tls->opts.streams:256;
    p->server_initial_dcid=hd.dcid;
    memcpy(p->alpn,tls->alpn,sizeof(p->alpn));p->tuic=tls->tuic;
    if(p->tuic)p->h3_mode=0;
    if(tls->http3)p->h3_mode=5;
    p->tx_limit=budget/2;p->rx_limit=budget/8*3;p->d_limit=budget/16;p->rx_credit=p->rx_limit/2;
    socklen_t ll=mq_server_sockaddr(&p->local,local),rl=mq_server_sockaddr(&p->remote,peer);
    if(!ll||!rl)goto fail;
    p->path=(ngtcp2_path){.local={(struct sockaddr*)&p->local,ll},.remote={(struct sockaddr*)&p->remote,rl}};
    if(!SSL_CTX_up_ref(tls->ctx))goto fail;
    p->ctx=tls->ctx;p->ssl=SSL_new(p->ctx);if(!p->ssl)goto fail;
    p->ref.get_conn=mq_get_conn;p->ref.user_data=p;SSL_set_app_data(p->ssl,&p->ref);
    SSL_set_accept_state(p->ssl);SSL_set_quic_use_legacy_codepoint(p->ssl,0);
    ngtcp2_callbacks cb={0};
    cb.recv_client_initial=ngtcp2_crypto_recv_client_initial_cb;
    cb.recv_crypto_data=ngtcp2_crypto_recv_crypto_data_cb;
    cb.encrypt=ngtcp2_crypto_encrypt_cb;cb.decrypt=ngtcp2_crypto_decrypt_cb;cb.hp_mask=ngtcp2_crypto_hp_mask_cb;
    cb.rand=mq_rand;cb.get_new_connection_id2=mq_new_cid;
    cb.get_path_challenge_data2=ngtcp2_crypto_get_path_challenge_data2_cb;
    cb.update_key=ngtcp2_crypto_update_key_cb;
    cb.delete_crypto_aead_ctx=ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cb.delete_crypto_cipher_ctx=ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cb.version_negotiation=ngtcp2_crypto_version_negotiation_cb;
    cb.recv_stream_data=mq_recv_stream;cb.recv_datagram=mq_recv_datagram;
    cb.acked_stream_data_offset=mq_acked;cb.stream_close=mq_stream_closed;
    cb.stream_open=mq_server_stream_open;cb.remove_connection_id=mq_server_retire_cid;
    ngtcp2_settings settings;ngtcp2_settings_default(&settings);
    settings.initial_ts=mq_now();settings.cc_algo=tls->cc==0?NGTCP2_CC_ALGO_RENO:tls->cc==1?NGTCP2_CC_ALGO_CUBIC:NGTCP2_CC_ALGO_BBR;
    settings.max_tx_udp_payload_size=MQ_PACKET;settings.max_window=p->rx_credit;settings.max_stream_window=p->rx_credit;
    ngtcp2_transport_params params;ngtcp2_transport_params_default(&params);
    params.original_dcid=hd.dcid;params.original_dcid_present=1;
    params.initial_max_streams_bidi=p->server_max_streams;params.initial_max_streams_uni=p->tuic?128:3;
    params.initial_max_stream_data_bidi_local=65536;params.initial_max_stream_data_bidi_remote=65536;
    params.initial_max_stream_data_uni=p->tuic?65804:65536;params.initial_max_data=1048576;
    params.max_datagram_frame_size=MQ_PACKET;params.max_idle_timeout=30*NGTCP2_SECONDS;
    if(mq_apply_options(p,&settings,&params,&tls->opts))goto fail;
    if(tls->early){
        /* Bind tickets to the stream limits used for early admission. */
        ngtcp2_transport_params tp;
        ngtcp2_transport_params_default(&tp);
        tp.initial_max_streams_bidi=params.initial_max_streams_bidi;
        tp.initial_max_streams_uni=params.initial_max_streams_uni;
        tp.initial_max_stream_data_bidi_local=params.initial_max_stream_data_bidi_local;
        tp.initial_max_stream_data_bidi_remote=params.initial_max_stream_data_bidi_remote;
        tp.initial_max_stream_data_uni=params.initial_max_stream_data_uni;
        tp.initial_max_data=params.initial_max_data;
        tp.max_datagram_frame_size=params.max_datagram_frame_size;
        uint8_t context[256];
        ngtcp2_ssize n=ngtcp2_transport_params_encode(context,sizeof(context),&tp);
        if(n<=0||!SSL_set_quic_early_data_context(p->ssl,context,(size_t)n))goto fail;
        SSL_set_early_data_enabled(p->ssl,1);
    }
    ngtcp2_cid scid={0};scid.datalen=MQ_SERVER_CID_LEN;
    if(RAND_bytes(scid.data,scid.datalen)!=1)goto fail;
    if(ngtcp2_conn_server_new(&p->conn,&hd.scid,&scid,&p->path,hd.version,&cb,&settings,&params,NULL,p)!=0)goto fail;
    if(tls->opts.profile && ngtcp2_conn_set_bbr_profile(p->conn,tls->opts.profile,settings.initial_ts))goto fail;
    ngtcp2_conn_set_keep_alive_timeout(p->conn,tls->opts.keep);
    ngtcp2_conn_set_tls_native_handle(p->conn,p->ssl);
    if((!p->tuic&&mq_h3_prepare(p)!=0)||mq_server_input(p,peer,initial,len)<0)goto fail;
    return p;
fail:
    p->failed=1;mq_free(p);return NULL;
}
int mq_server_matches(mq_engine *p,const uint8_t *packet,size_t len){
    if(!p||!p->server||p->failed||!packet||!len)return 0;
    ngtcp2_version_cid v;
    if(ngtcp2_pkt_decode_version_cid(&v,packet,len,MQ_SERVER_CID_LEN)!=0)return 0;
    if(v.dcidlen==p->server_initial_dcid.datalen&&!memcmp(v.dcid,p->server_initial_dcid.data,v.dcidlen))return 1;
    ngtcp2_cid ids[16];size_t n=ngtcp2_conn_get_scid2(p->conn,NULL);
    if(n>sizeof(ids)/sizeof(ids[0]))return 0;
    ngtcp2_conn_get_scid2(p->conn,ids);
    for(size_t i=0;i<n;i++)if(v.dcidlen==ids[i].datalen&&!memcmp(v.dcid,ids[i].data,v.dcidlen))return 1;
    return 0;
}
int mq_server_input(mq_engine *p,const struct mq_server_addr *peer,const uint8_t *packet,size_t len){
    if(!p||!p->server||p->failed||!packet||!len)return -1;
    struct sockaddr_storage remote;socklen_t rl=mq_server_sockaddr(&remote,peer);
    if(!rl||remote.ss_family!=p->remote.ss_family)return 0;
    /* A client can rebind its source port while hopping server ports.
     * ngtcp2 authenticates the packet and validates the new path itself. */
    ngtcp2_path path=p->path;
    path.remote.addr=(struct sockaddr*)&remote;path.remote.addrlen=rl;
    ngtcp2_pkt_info pi={0};
    int rv=ngtcp2_conn_read_pkt(p->conn,&path,&pi,packet,len,mq_now());
    if(rv==NGTCP2_ERR_DISCARD_PKT)return 0;
    if(rv){p->failed=1;return -1;}
    p->rx_packets++;return 1;
}
int mq_server_tick(mq_engine *p){
    if(!p||!p->server||p->failed)return -1;
    uint64_t now=mq_now();
    if(ngtcp2_conn_get_expiry2(p->conn)<=now&&ngtcp2_conn_handle_expiry(p->conn,now)!=0)goto fail;
    int ready=mq_ready(p);if(ready<0)goto fail;
    if(p->h3&&ready&&!p->h3_bound&&mq_h3_bind(p)!=0)goto fail;
    if(p->h3&&mq_h3_pump(p)<0)goto fail;
    for(mq_stream *s=p->streams,*next;s;s=next){
        next=s->next;if(s->closed&&(s->abandoned||s->detached)&&!s->rx_len)mq_release(p,s->id);
    }
    return 0;
fail:p->failed=1;return -1;
}
int mq_server_packet(mq_engine *p,uint8_t *out,size_t cap){
    if(!p||!p->server||p->failed||!out)return -1;
    if(!p->pending_packet){int rv=build_packet(p);if(rv<0){p->failed=1;return -1;}if(!rv)return 0;}
    if(cap<p->pending_packet)return -2;
    size_t n=p->pending_packet;memcpy(out,p->packet,n);
    p->pending_packet=p->pending_offset=p->segment=0;
    ngtcp2_conn_update_pkt_tx_time(p->conn,mq_now());p->tx_packets++;return (int)n;
}
int mq_server_auth_request(mq_engine *p,char *out,size_t cap){
    if(!p||!p->server||p->failed)return -1;
    if(!p->server_auth_pending||p->h3_done)return 0;
    if(p->server_bad||!p->server_method||!p->server_authority||!p->server_path||!p->server_auth_seen)return -2;
    size_t n=strlen(p->server_auth);
    if(!out||cap<=n)return -1;
    memcpy(out,p->server_auth,n+1);return 1;
}
int mq_server_auth_reply(mq_engine *p,int allow,int udp,uint64_t tx,uint64_t rx,int ignore_client){
    if(!p||!p->server||p->failed||!p->server_auth_pending||p->h3_done||!p->h3_bound)return -1;
    if(p->server_bad||!p->server_method||!p->server_authority||!p->server_path||!p->server_auth_seen)allow=0;
    /* Match upstream: ignore_client with no configured receive bandwidth
     * is the auto/BBR mode. With configured RX, a client advertising zero
     * cannot bypass the configured bandwidth policy. */
    int auto_cc=ignore_client&&!rx;
    if(ignore_client&&rx&&!p->server_client_rx)allow=0;
    char rate[32];if(auto_cc)strcpy(rate,"auto");else snprintf(rate,sizeof(rate),"%llu",(unsigned long long)rx);
    nghttp3_nv fields[]={h3_nv(":status",allow?"233":"404",0),h3_nv("content-length","0",0),
        h3_nv("hysteria-udp",udp?"true":"false",0),h3_nv("hysteria-cc-rx",rate,0)};
    if(nghttp3_conn_submit_response(p->h3,p->h3_auth_id,fields,allow?4:2,NULL)!=0){p->failed=1;return -1;}
    if(allow){
        uint64_t rate_tx=auto_cc?0:p->server_client_rx;
        if(rate_tx&&tx&&tx<rate_tx)rate_tx=tx;
        if(ngtcp2_conn_set_cc_brutal(p->conn,rate_tx,mq_now())!=0){p->failed=1;return -1;}
        p->server_brutal_rate=rate_tx;
    }
    p->h3_udp=allow&&udp;p->h3_done=allow?1:-1;p->server_auth_pending=0;
    OPENSSL_cleanse(p->server_auth,sizeof(p->server_auth));return 0;
}
uint64_t mq_server_brutal_rate(mq_engine *p){return p&&p->server?p->server_brutal_rate:0;}
int mq_server_authenticated(mq_engine *p){return p&&p->server&&!p->failed&&p->h3_done==1;}
int mq_server_peer(mq_engine *p,struct mq_server_addr *a){
    if(!p||!p->server||!a)return -1;
    memset(a,0,sizeof(*a));
    if(p->remote.ss_family==AF_INET){
        struct sockaddr_in *v=(void*)&p->remote;a->family=4;a->port=ntohs(v->sin_port);memcpy(a->ip,&v->sin_addr,4);return 0;
    }
    if(p->remote.ss_family==AF_INET6){
        struct sockaddr_in6 *v=(void*)&p->remote;a->family=6;a->port=ntohs(v->sin6_port);a->scope=v->sin6_scope_id;memcpy(a->ip,&v->sin6_addr,16);return 0;
    }
    return -1;
}
int64_t mq_server_next_stream(mq_engine *p){
    if(!p||!p->server||p->failed)return -1;
    if(p->h3_done!=1)return -2;
    for(mq_stream *s=p->streams;s;s=s->next){
        if((s->id&3)==0&&!s->h3&&!s->closed&&!s->server_claimed&&s->rx_len){
            s->server_claimed=1;return s->id;
        }
    }
    return -2;
}
int mq_server_tcp_request(mq_engine *p,int64_t id,struct hy2_tcp_request_stream *state,struct hy2_tcp_req *out){
    if(!p||!p->server||p->h3_done!=1)return -1;
    mq_stream *s=find_stream(p,id);if(!s||!s->server_claimed||s->h3||!state||!out)return -1;
    while(s->rx_len){
        mq_chunk *b=s->rx_head;if(!b||b->len<=b->pos)return -1;
        size_t used=0;int rv=hy2_tcp_request_feed(state,b->data+b->pos,b->len-b->pos,&used,out);
        if(used&&mq_read(p,id,NULL,used)!=(int)used)return -1;
        if(rv)return rv;if(!used)return -1;
    }
    return s->read_fin||s->closed||s->failed?-1:0;
}

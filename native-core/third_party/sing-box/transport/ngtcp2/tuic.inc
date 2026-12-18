/* TUIC v5 uses raw QUIC even when the negotiated ALPN is h3. */
int mq_tuic_configure(mq_server_listener *l,const uint8_t *alpn,size_t n,int cc){
    if(!l||l->count||!n||n>255||cc<0||cc>2)return -1;
    l->tls->tuic=1;
    l->tls->cc=cc;
    l->tls->alpn[0]=n;
    memcpy(l->tls->alpn+1,alpn,n);
    return 0;
}

int mq_tuic_verify(mq_engine *p,const uint8_t *auth,const uint8_t *password,size_t n){
    uint8_t token[32];
    if(!p||!p->server||!p->tuic||p->h3_done||auth[0]!=5||auth[1]!=0)return -1;
    if(mq_export(p,auth+2,16,password,n,token,sizeof(token)))return -1;
    int match=CRYPTO_memcmp(token,auth+18,sizeof(token))==0;
    OPENSSL_cleanse(token,sizeof(token));
    if(!match)return -1;
    p->h3_done=1;
    p->h3_udp=1;
    return 0;
}

/* Return stream credit only when the application consumes the complete
 * command. The negotiated stream count bounds queued commands as well. */
int mq_tuic_receive(mq_engine *p,uint8_t *data,size_t cap){
    if(!p||!p->tuic||p->failed)return -1;
    mq_stream *next=NULL;
    for(mq_stream *s=p->streams;s;s=s->next){
        if((s->id&3)!=(p->server?2:3)||!s->closed||!s->read_fin||!s->rx_len)continue;
        /* UDP commands may complete before AUTH, including 50-byte packets. */
        if(p->server&&!p->h3_done){
            if(s->rx_len!=50)continue;
            mq_chunk *b=s->rx_head;
            if(b->data[b->pos]!=5)continue;
            if((b->pos+1<b->len?b->data[b->pos+1]:b->next->data[b->next->pos])!=0)continue;
        }
        if(!next||s->id<next->id)next=s;
    }
    if(!next)return 0;
    if(next->rx_len>cap)return -1;
    int n=mq_read(p,next->id,data,cap);
    if(n<=0||mq_release(p,next->id)!=1)return -1;
    ngtcp2_conn_extend_max_streams_uni(p->conn,1);
    return n;
}

int mq_tuic_stream(mq_engine *p,uint16_t sid,uint16_t seq,const uint8_t *addr,size_t alen,
                   const uint8_t *data,size_t len){
    if(!p||!p->tuic||!addr||!alen||alen>259||len>65535)return -1;
    uint8_t header[269]={5,2,sid>>8,sid,seq>>8,seq,1,0,len>>8,len};
    memcpy(header+10,addr,alen);
    int64_t id=mq_open(p,1);
    if(id==NGTCP2_ERR_STREAM_ID_BLOCKED)return 0;
    if(id<0)return -1;
    int rv=mq_write(p,id,header,10+alen,!len);
    if(rv==1&&len)rv=mq_write(p,id,data,len,1);
    if(rv!=1){mq_abort(p,id,0);return rv;}
    find_stream(p,id)->detached=1;
    return 1;
}

int mq_tuic_early_server(mq_server_listener *l){
    static const uint8_t context[]="tuic-v5";
    if(!l||l->count||!l->tls->tuic)return -1;
    if(!SSL_CTX_set_session_id_context(l->tls->ctx,context,sizeof(context)-1))return -1;
    l->tls->early=1;
    return 0;
}

/* Tickets never leave the owning outbound. Serialize the remembered QUIC
 * transport parameters with the BoringSSL session for the next connection. */
int mq_tuic_ticket(mq_engine *p,uint8_t *dst,size_t cap){
    if(!p||!p->ticket||cap<3||mq_ready(p)!=1)return 0;
    ngtcp2_ssize n=ngtcp2_conn_encode_0rtt_transport_params2(p->conn,dst+2,cap-2);
    if(n<=0||n>65535)return 0;
    size_t size=0;
    uint8_t *raw=NULL;
    if(!SSL_SESSION_to_bytes(p->ticket,&raw,&size))return 0;
    int result=0;
    if(size<=cap-2-(size_t)n){
        dst[0]=n>>8;dst[1]=n;
        memcpy(dst+2+n,raw,size);
        result=(int)(2+n+size);
    }
    OPENSSL_cleanse(raw,size);
    OPENSSL_free(raw);
    return result;
}

int mq_tuic_resume(mq_engine *p,const uint8_t *src,size_t len,const uint8_t *uuid){
    if(!p||!p->tuic||p->server||len<3)return 0;
    size_t n=((size_t)src[0]<<8)|src[1];
    if(n>=len-2)return 0;
    SSL_SESSION *session=SSL_SESSION_from_bytes(src+2+n,len-2-n,p->ctx);
    if(!session)return 0;
    int ok=SSL_SESSION_early_data_capable(session)&&SSL_set_session(p->ssl,session);
    SSL_SESSION_free(session);
    if(!ok)return 0;
    if(ngtcp2_conn_decode_and_set_0rtt_transport_params(p->conn,src+2,n))return -1;
    SSL_set_early_data_enabled(p->ssl,1);
    /* Only the auth prefix is replayable. The exporter proof must be
     * derived from this handshake before any destination can be routed. */
    uint8_t prefix[18]={5,0};
    memcpy(prefix+2,uuid,16);
    p->early_auth=1;
    if(mq_open(p,1)!=2||mq_write(p,2,prefix,sizeof(prefix),0)!=1)return -1;
    return 1;
}

int mq_tuic_accepted(mq_engine *p){
    if(!p||mq_ready(p)!=1)return -1;
    if(p->server)return p->early_received;
    if(!p->early_auth)return 0;
    p->early_auth=0;
    if(SSL_early_data_accepted(p->ssl))return 1;
    /* BoringSSL's ngtcp2 adapter discards rejected 0-RTT streams.
     * Release our corresponding TX storage before reusing stream ID 2. */
    if(!ngtcp2_conn_get_tls_early_data_rejected2(p->conn)&&
       ngtcp2_conn_tls_early_data_rejected(p->conn))return -1;
    mq_stream *s=find_stream(p,2);
    if(s){s->closed=1;if(mq_release(p,2)!=1)return -1;}
    return 0;
}

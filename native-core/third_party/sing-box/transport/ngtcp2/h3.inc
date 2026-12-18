/* nghttp3 integration for the existing native ngtcp2 client.
 * Included after mq_open/mq_write/mq_read. All operations are serialized
 * by EventConn. HTTP bytes are copied into the existing ACK-owned stream
 * buffers; no second QUIC scheduler or socket.
 */
static int h3_equal(nghttp3_vec v,const char *s) {
    size_t n=strlen(s); return v.len==n && !memcmp(v.base,s,n);
}
/* RFC 8484 responses must be successful HTTP DNS wire messages. Keep
 * HTTP status, body length and lifecycle isolated per QUIC stream. */
static int doh_header(mq_engine *p,int64_t id,nghttp3_vec n,nghttp3_vec v){
    mq_stream *s=find_stream(p,id);
    if(!s||s->uni||!s->h3)return NGHTTP3_ERR_CALLBACK_FAILURE;
    if(h3_equal(n,":status")){
        if(s->doh_status||v.len!=3||v.base[0]<'1'||v.base[0]>'5'||v.base[1]<'0'||v.base[1]>'9'||v.base[2]<'0'||v.base[2]>'9')return NGHTTP3_ERR_CALLBACK_FAILURE;
        s->doh_status=(v.base[0]-'0')*100+(v.base[1]-'0')*10+v.base[2]-'0';
    }else if(h3_equal(n,"content-type")){
        const char mime[]="application/dns-message";size_t len=sizeof(mime)-1;
        s->doh_mime=v.len>=len&&!strncasecmp((const char*)v.base,mime,len)&&(v.len==len||v.base[len]==';');
    }
    return 0;
}
/* The server only exposes complete, bounded auth requests to its owner.
 * It never authorizes a stream on receipt of a password alone. */
static int hy2_server_header(mq_engine *p,nghttp3_vec n,nghttp3_vec v){
    if(h3_equal(n,":method"))p->server_method=h3_equal(v,"POST");
    else if(h3_equal(n,":authority"))p->server_authority=h3_equal(v,"hysteria");
    else if(h3_equal(n,":path"))p->server_path=h3_equal(v,"/auth");
    else if(h3_equal(n,"hysteria-auth")){
        if(p->server_auth_seen++||!v.len||v.len>=sizeof(p->server_auth)||memchr(v.base,0,v.len))p->server_bad=1;
        else {memcpy(p->server_auth,v.base,v.len);p->server_auth[v.len]=0;}
    }else if(h3_equal(n,"hysteria-cc-rx")){
        if(p->server_rx_seen++||!v.len||v.len>20){p->server_bad=1;return 0;}
        uint64_t rate=0;
        for(size_t i=0;i<v.len;i++){
            unsigned digit=(unsigned)(v.base[i]-'0');
            if(digit>9||rate>(UINT64_MAX-digit)/10){p->server_bad=1;return 0;}
            rate=rate*10+digit;
        }
        p->server_client_rx=rate;
    }
    return 0;
}
static int mq_http_field(mq_engine *,int64_t,nghttp3_vec,nghttp3_vec);
static int h3_header(nghttp3_conn *c,int64_t id,int32_t token,
    nghttp3_rcbuf *name,nghttp3_rcbuf *value,uint8_t flags,void *user,void *stream) {
    (void)c;(void)token;(void)flags;(void)stream;
    mq_engine *p=user;
    nghttp3_vec n=nghttp3_rcbuf_get_buf(name),v=nghttp3_rcbuf_get_buf(value);
    if(p->h3_mode==5)return mq_http_field(p,id,n,v);
    if(p->server)return id==p->h3_auth_id?hy2_server_header(p,n,v):NGHTTP3_ERR_CALLBACK_FAILURE;
    if(p->h3_mode==3)return doh_header(p,id,n,v);
    if(id!=p->h3_auth_id) return NGHTTP3_ERR_CALLBACK_FAILURE;
    if(h3_equal(n,":status")) {
        if(p->h3_status || v.len!=3 || v.base[0]<'1' || v.base[0]>'5' ||
           v.base[1]<'0' || v.base[1]>'9' || v.base[2]<'0' || v.base[2]>'9')
            return NGHTTP3_ERR_CALLBACK_FAILURE;
        p->h3_status=(v.base[0]-'0')*100+(v.base[1]-'0')*10+v.base[2]-'0';
    } else if(p->h3_mode==2) {
        if(h3_equal(n,"capsule-protocol"))p->h3_capsule=h3_equal(v,"?1");
    } else if(h3_equal(n,"hysteria-udp")) {
        if(p->h3_udp!=-1 || (!h3_equal(v,"true")&&!h3_equal(v,"false"))) return NGHTTP3_ERR_CALLBACK_FAILURE;
        p->h3_udp=h3_equal(v,"true");
    } else if(h3_equal(n,"hysteria-cc-rx")) {
        if(p->h3_cc_seen)return NGHTTP3_ERR_CALLBACK_FAILURE;
        p->h3_cc_seen=1;
        if(h3_equal(v,"auto"))p->h3_cc_auto=1;
        else {
            if(!v.len||v.len>20)return NGHTTP3_ERR_CALLBACK_FAILURE;
            uint64_t n=0;
            for(size_t i=0;i<v.len;i++){
                unsigned digit=(unsigned)(v.base[i]-'0');
                if(digit>9||n>(UINT64_MAX-digit)/10)return NGHTTP3_ERR_CALLBACK_FAILURE;
                n=n*10+digit;
            }
            p->h3_server_rx=n;
        }
    }
    return 0;
}
static int h3_headers_end(nghttp3_conn *c,int64_t id,int fin,void *user,void *stream) {
    (void)c;(void)fin;(void)stream;
    mq_engine *p=user;
    if(p->h3_mode==5){
        mq_stream *s=find_stream(p,id);
        if(!s)return NGHTTP3_ERR_CALLBACK_FAILURE;
        if(!p->server && s->doh_status<200){
            s->fields_len=0;s->doh_status=0;
        }else s->headers_ready=1;
        return 0;
    }
    if(p->server)return id==p->h3_auth_id?0:NGHTTP3_ERR_CALLBACK_FAILURE;
    if(p->h3_mode==3){
        mq_stream *s=find_stream(p,id);if(!s||!s->doh_status)return NGHTTP3_ERR_CALLBACK_FAILURE;
        if(s->doh_status<200){s->doh_status=s->doh_mime=0;return 0;}
        s->doh_headers=1;
        if(s->doh_status!=200||!s->doh_mime)s->doh_bad=1;
        return 0;
    }
    if(id!=p->h3_auth_id) return NGHTTP3_ERR_CALLBACK_FAILURE;
    if(p->h3_status<200){p->h3_status=0;p->h3_udp=-1;p->h3_cc_seen=p->h3_cc_auto=0;p->h3_server_rx=0;return 0;}
    if(p->h3_mode==2){p->h3_done=(p->h3_status>=200&&p->h3_status<300&&p->h3_capsule&&!fin)?1:-1;return 0;}
    p->h3_done=(p->h3_status==233 && p->h3_done>=0)?1:-1;
    return 0;
}
static int h3_recv_body(nghttp3_conn *c,int64_t id,const uint8_t *data,size_t len,void *user,void *stream) {
    (void)c;(void)stream;
    mq_engine *p=user;
    if(p->h3_mode==5){
        mq_stream *s=find_stream(p,id);
        if(!s||!s->headers_ready)return NGHTTP3_ERR_CALLBACK_FAILURE;
        if(s->discard_read)return mq_h3_credit(p,id,len)?NGHTTP3_ERR_CALLBACK_FAILURE:0;
        return mq_store_rx(p,s,s->rx_offset,data,len,0);
    }
    if(p->server){if(len)p->server_bad=1;return mq_h3_credit(p,id,len)?NGHTTP3_ERR_CALLBACK_FAILURE:0;}
    if(p->h3_mode==3){
        mq_stream *s=find_stream(p,id);
        if(!s||!s->doh_headers)return NGHTTP3_ERR_CALLBACK_FAILURE;
        if(s->discard_read||s->abandoned||s->doh_bad||s->rx_len>65535||len>65535-s->rx_len){
            s->doh_bad=1;
            return mq_h3_credit(p,id,len)?NGHTTP3_ERR_CALLBACK_FAILURE:0;
        }
        if(mq_store_rx(p,s,s->rx_offset,data,len,0)!=0)return NGHTTP3_ERR_CALLBACK_FAILURE;
        return 0;
    }
    if(p->h3_mode==2&&id==p->h3_auth_id){
        mq_stream *s=find_stream(p,id);
        if(!s||mq_store_rx(p,s,s->rx_offset,data,len,0)!=0)return NGHTTP3_ERR_CALLBACK_FAILURE;
        /* credit capsule body only when the owner consumes it via mq_read */
        return 0;
    }
    return mq_h3_credit(user,id,len)?NGHTTP3_ERR_CALLBACK_FAILURE:0;
}
static int h3_deferred(nghttp3_conn *c,int64_t id,size_t len,void *user,void *stream) {
    (void)c;(void)stream;
    return mq_h3_credit(user,id,len)?NGHTTP3_ERR_CALLBACK_FAILURE:0;
}
static nghttp3_nv h3_nv(const char *n,const char *v,uint8_t flags) {
    nghttp3_nv nv={.name=(uint8_t*)n,.value=(uint8_t*)v,.namelen=strlen(n),.valuelen=strlen(v),.flags=flags};
    return nv;
}
static int h3_settings(nghttp3_conn *c,const nghttp3_settings *settings,void *user){
    (void)c;mq_engine *p=user;
    p->h3_settings_seen=1;p->h3_peer_connect=settings->enable_connect_protocol;p->h3_peer_datagram=settings->h3_datagram;
    return 0;
}
static int h3_end_stream(nghttp3_conn *c,int64_t id,void *user,void *stream){
    (void)c;(void)stream;mq_engine *p=user;
    if(p->h3_mode==5){
        mq_stream *s=find_stream(p,id);
        if(s)s->read_fin=1;
        return 0;
    }
    if(p->server){
        if(id!=p->h3_auth_id)return NGHTTP3_ERR_CALLBACK_FAILURE;
        if(!p->h3_done)p->server_auth_pending=1;
        return 0;
    }
    if(p->h3_mode==3){
        mq_stream *s=find_stream(p,id);if(s)s->read_fin=1;
        return 0;
    }
    if(p->h3_mode==2&&id==p->h3_auth_id){
        mq_stream *s=find_stream(p,id);if(s)s->read_fin=1;p->h3_done=-1;
    }
    return 0;
}
static int mq_h3_prepare(mq_engine *p) {
    nghttp3_callbacks cb={0};
    cb.recv_header=h3_header;cb.end_headers=h3_headers_end;
    cb.recv_data=h3_recv_body;cb.deferred_consume=h3_deferred;cb.recv_settings=h3_settings;cb.end_stream=h3_end_stream;
    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    settings.qpack_max_dtable_capacity=0;
    settings.qpack_blocked_streams=0;
    /* Steer deliberately omits H3_DATAGRAM for Hysteria2. Otherwise
     * quic-go HTTP/3 and Hysteria2 compete for raw QUIC datagrams.
     * MASQUE, in contrast, requires HTTP Datagram negotiation. */
    settings.h3_datagram=(p->h3_mode==2||p->h3_mode==6);
    if(p->server&&p->h3_mode==6)
        settings.enable_connect_protocol=1;
    settings.max_field_section_size=65536;
    p->h3_auth_id=-1;p->h3_udp=-1;
    if(p->server){
        int rv=nghttp3_conn_server_new(&p->h3,&cb,&settings,NULL,p);
        if(!rv)nghttp3_conn_set_max_client_streams_bidi(p->h3,p->server_max_streams);
        return rv;
    }
    return nghttp3_conn_client_new(&p->h3,&cb,&settings,NULL,p);
}
static int mq_h3_bind(mq_engine *p){
    if(p->h3_bound)return 0;
    int64_t ctrl=mq_open(p,1),enc=mq_open(p,1),dec=mq_open(p,1);
    if(ctrl<0||enc<0||dec<0)return -1;
    find_stream(p,ctrl)->h3=1;find_stream(p,enc)->h3=1;find_stream(p,dec)->h3=1;
    if(nghttp3_conn_bind_control_stream(p->h3,ctrl)!=0 ||
       nghttp3_conn_bind_qpack_streams(p->h3,enc,dec)!=0)return -1;
    p->h3_bound=1;return 0;
}
int mq_h3_start(mq_engine *p,const char *password,uint64_t tx_bps,uint64_t rx_bps,int debug) {
    if(!p||!p->h3||p->h3_mode!=1||p->h3_auth_id!=-1||mq_ready(p)!=1||!password||!*password) return -1;
    p->h3_client_tx=tx_bps;p->h3_brutal_debug=debug;
    if(mq_h3_bind(p)!=0)goto fail;
    int64_t auth=mq_open(p,0);
    if(auth<0)goto fail;
    p->h3_auth_id=auth;find_stream(p,auth)->h3=1;
    char rx[32];snprintf(rx,sizeof(rx),"%llu",(unsigned long long)rx_bps);
    nghttp3_nv fields[]={
        h3_nv(":method","POST",0),h3_nv(":scheme","https",0),
        h3_nv(":authority","hysteria",0),h3_nv(":path","/auth",0),
        h3_nv("hysteria-auth",password,NGHTTP3_NV_FLAG_NEVER_INDEX),
        h3_nv("hysteria-cc-rx",rx,0),h3_nv("content-length","0",0)
    };
    if(nghttp3_conn_submit_request(p->h3,auth,fields,sizeof(fields)/sizeof(fields[0]),NULL,NULL)!=0)goto fail;
    return 0;
fail:
    p->failed=1;return -1;
}
int mq_h3_status(mq_engine *p,int *udp) {
    if(!p||p->failed||!p->h3)return -1;
    if(p->h3_done==1&&!p->h3_cc_applied){
        /* Same negotiation as Steer. No configured upload rate or a
         * server's auto response means BBR, not an arbitrary limit. */
        uint64_t rate=p->h3_cc_auto?0:p->h3_client_tx;
        if(rate&&p->h3_server_rx&&p->h3_server_rx<rate)rate=p->h3_server_rx;
        if(ngtcp2_conn_set_cc_brutal(p->conn,rate,mq_now())!=0)return -1;
        p->h3_cc_applied=1;
        if(p->h3_brutal_debug)fprintf(stderr,"HYSTERIA2_CC=%s TX_BYTES_PER_SEC=%llu\n",rate?"brutal":"bbr",(unsigned long long)rate);
    }
    if(udp)*udp=p->h3_udp==1;
    return p->h3_done;
}
static int mq_h3_pump(mq_engine *p) {
    if(!p->h3_bound)return 0;
    int progress=0;
    /* Work budget per loop iteration, not a transfer speed limit. */
    for(unsigned i=0;i<64;i++) {
        nghttp3_vec vec[16];
        int64_t id=-1;int fin=0;
        nghttp3_ssize n=nghttp3_conn_writev_stream(p->h3,&id,&fin,vec,16);
        if(n<0)return NGTCP2_ERR_CALLBACK_FAILURE;
        if(id<0)break;
        size_t k=0;
        while(k<(size_t)n&&!vec[k].len)k++;
        if(k==(size_t)n) {
            if(!fin)break;
            int rv=mq_write(p,id,NULL,0,1);
            if(rv<0)return NGTCP2_ERR_CALLBACK_FAILURE;
            if(rv==0)break;
            if(nghttp3_conn_add_write_offset(p->h3,id,0)!=0)return NGTCP2_ERR_CALLBACK_FAILURE;
            progress=1;continue;
        }
        int last=1;
        for(size_t j=k+1;j<(size_t)n;j++)if(vec[j].len){last=0;break;}
        int64_t used=mq_write_some(p,id,vec[k].base,vec[k].len,fin&&last);
        if(used<0)return NGTCP2_ERR_CALLBACK_FAILURE;
        if(!used)break;
        if(nghttp3_conn_add_write_offset(p->h3,id,(size_t)used)!=0)return NGTCP2_ERR_CALLBACK_FAILURE;
        progress=1;
    }
    return progress;
}

/* RFC 9484 CONNECT-IP client on the same HTTP/3 scheduler.
 * The current transport profile uses one long-lived CONNECT stream, the
 * standard Capsule-Protocol header, and native HTTP Datagrams (context 0).
 * It requests IPv4 and IPv6 addresses. No IP device is opened here. */
static nghttp3_ssize masque_body(nghttp3_conn *c,int64_t id,nghttp3_vec *vec,size_t count,uint32_t *flags,void *user,void *stream){
    (void)c;(void)flags;(void)stream;mq_engine *p=user;
    if(id!=p->h3_auth_id||!count)return NGHTTP3_ERR_CALLBACK_FAILURE;
    if(p->masque_request_read)return NGHTTP3_ERR_WOULDBLOCK;
    vec[0]=(nghttp3_vec){.base=p->masque_request,.len=p->masque_request_len};
    p->masque_request_read=1;return 1;
}
int64_t mq_masque_start(mq_engine *p,const char *authority,const char *path,const char *authorization,int udp){
    if(!p||!p->h3||p->h3_auth_id!=-1||mq_ready(p)!=1||!authority||!*authority||!path||path[0]!='/')return -1;
    if(p->h3_mode!=2)return -1;
    if(mq_h3_bind(p)!=0)goto fail;
    if(!p->h3_settings_seen)return -2;
    if(!p->h3_peer_connect||!p->h3_peer_datagram||!mq_max_datagram(p))goto fail;
    p->connect_udp=!!udp;
    if(udp){
        /* CONNECT-UDP has no address assignment request. Leave the extended
         * CONNECT stream open for capsules without sending an empty DATA. */
        p->masque_request_read=1;
    }else{
    uint8_t zero[16]={0},request[48];size_t n4=0,n6=0;
    if(xqc_h3_ext_connectip_build_address_request(request,sizeof(request),&n4,1,4,zero,32)!=XQC_OK ||
       xqc_h3_ext_connectip_build_address_request(request+n4,sizeof(request)-n4,&n6,2,6,zero,128)!=XQC_OK ||
       xqc_h3_ext_capsule_encode(p->masque_request,sizeof(p->masque_request),&p->masque_request_len,XQC_H3_CAPSULE_ADDRESS_REQUEST,request,n4+n6)!=XQC_OK)goto fail;
    }
    int64_t id=mq_open(p,0);if(id<0)goto fail;
    p->h3_auth_id=id;find_stream(p,id)->h3=1;
    nghttp3_nv fields[]={
        h3_nv(":method","CONNECT",0),h3_nv(":scheme","https",0),
        h3_nv(":authority",authority,0),h3_nv(":path",path,0),
        h3_nv(":protocol",udp?"connect-udp":"connect-ip",0),h3_nv("capsule-protocol","?1",0),
        h3_nv(udp?"proxy-authorization":"authorization",authorization?authorization:"",NGHTTP3_NV_FLAG_NEVER_INDEX)
    };
    size_t count=sizeof(fields)/sizeof(fields[0]);if(!authorization||!*authorization)count--;
    nghttp3_data_reader dr={.read_data=masque_body};
    if(nghttp3_conn_submit_request(p->h3,id,fields,count,&dr,NULL)!=0)goto fail;
    return id;
fail:
    p->failed=1;return -1;
}
int mq_masque_status(mq_engine *p){
    return !p||p->failed||p->h3_mode!=2?-1:p->h3_done;
}

/* DoH uses the same ngtcp2 event loop, HTTP/3 control streams, TLS
 * verification and ACK-owned memory as Hysteria2/MASQUE. */
static nghttp3_ssize doh_body(nghttp3_conn *c,int64_t id,nghttp3_vec *vec,size_t count,uint32_t *flags,void *user,void *stream){
    (void)c;(void)stream;mq_engine *p=user;mq_stream *s=find_stream(p,id);
    if(!s||!count||!s->doh_request)return NGHTTP3_ERR_CALLBACK_FAILURE;
    *flags|=NGHTTP3_DATA_FLAG_EOF;
    if(s->doh_request_read)return 0;
    s->doh_request_read=1;
    vec[0]=(nghttp3_vec){.base=s->doh_request,.len=s->doh_request_len};
    return 1;
}
int64_t mq_doh_start(mq_engine *p,const char *authority,const char *path,int post,const uint8_t *data,size_t len){
    if(!p||!p->h3||p->h3_mode!=3||mq_ready(p)!=1||!authority||!*authority||!path||path[0]!='/'||
        len>65535||(post&&(!data||!len))||(!post&&len))return -1;
    if(mq_h3_bind(p)!=0){p->failed=1;return -1;}
    if(p->tx_mem>p->tx_limit||len+sizeof(mq_stream)>p->tx_limit-p->tx_mem)return -1;
    uint8_t *body=NULL;
    if(post){body=malloc(len);if(!body)return -1;memcpy(body,data,len);}
    int64_t id=mq_open(p,0);
    if(id<0){free(body);return id;}
    mq_stream *s=find_stream(p,id);s->h3=1;
    s->doh_request=body;s->doh_request_len=len;p->tx_mem+=len;
    if(p->tx_mem>p->max_tx_mem)p->max_tx_mem=p->tx_mem;
    char length[24];snprintf(length,sizeof(length),"%zu",len);
    nghttp3_nv fields[]={
        h3_nv(":method",post?"POST":"GET",0),h3_nv(":scheme","https",0),
        h3_nv(":authority",authority,0),h3_nv(":path",path,0),
        h3_nv("accept","application/dns-message",0),
        h3_nv("content-type","application/dns-message",0),h3_nv("content-length",length,0)
    };
    nghttp3_data_reader dr={.read_data=doh_body};
    if(nghttp3_conn_submit_request(p->h3,id,fields,post?7:5,post?&dr:NULL,NULL)!=0){
        p->failed=1;return -1;
    }
    return id;
}
int mq_doh_result(mq_engine *p,int64_t id){
    if(!p||p->failed||p->h3_mode!=3)return -1;
    mq_stream *s=find_stream(p,id);
    if(!s||s->failed||s->doh_bad)return -1;
    if(!s->read_fin)return s->closed?-1:0;
    return s->doh_headers&&s->doh_status==200&&s->doh_mime&&s->rx_len>=12&&s->rx_len<=65535?(int)s->rx_len:-1;
}
int mq_doh_cancel(mq_engine *p,int64_t id){
    if(!p||p->h3_mode!=3)return -1;
    mq_stream *s=find_stream(p,id);
    if(!s)return 0;
    if(!s->closed){
        nghttp3_conn_shutdown_stream_write(p->h3,id);
        (void)nghttp3_conn_shutdown_stream_read(p->h3,id);
    }
    return mq_abort(p,id,0x10c); /* H3_REQUEST_CANCELLED */
}

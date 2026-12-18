/* Multiplex ordinary HTTP requests on the existing QUIC scheduler. The
 * length-prefixed fields below are local ABI data, never wire framing. */
int mq_http_server(mq_server_listener *l){
    if(!l||l->count||l->tls->tuic)return -1;
    l->tls->http3=1;
    return 0;
}

static int mq_http_field(mq_engine *p,int64_t id,nghttp3_vec name,nghttp3_vec value){
    mq_stream *s=find_stream(p,id);
    if(!s||!name.len||name.len>65535||value.len>65535)return NGHTTP3_ERR_CALLBACK_FAILURE;
    size_t size=4+name.len+value.len;
    if(size>65536-s->fields_len)return NGHTTP3_ERR_CALLBACK_FAILURE;
    if(!p->server&&h3_equal(name,":status")){
        if(value.len!=3||value.base[0]<'1'||value.base[0]>'5')return NGHTTP3_ERR_CALLBACK_FAILURE;
        s->doh_status=(value.base[0]-'0')*100+(value.base[1]-'0')*10+value.base[2]-'0';
    }
    size_t required=s->fields_len+size;
    if(required>s->fields_cap){
        size_t cap=s->fields_cap?s->fields_cap:256;
        while(cap<required)cap*=2;
        if(p->rx_mem>p->rx_limit||cap-s->fields_cap>p->rx_limit-p->rx_mem)return NGHTTP3_ERR_CALLBACK_FAILURE;
        uint8_t *fields=realloc(s->fields,cap);
        if(!fields)return NGHTTP3_ERR_CALLBACK_FAILURE;
        p->rx_mem+=cap-s->fields_cap;
        s->fields=fields;s->fields_cap=cap;
    }
    uint8_t *dst=s->fields+s->fields_len;
    dst[0]=name.len>>8;dst[1]=name.len;dst[2]=value.len>>8;dst[3]=value.len;
    memcpy(dst+4,name.base,name.len);
    if(value.len)memcpy(dst+4+name.len,value.base,value.len);
    s->fields_len=required;
    return 0;
}

int64_t mq_http_next(mq_engine *p){
    if(!p||p->h3_mode!=5||!p->server||p->failed)return -1;
    for(mq_stream *s=p->streams;s;s=s->next){
        if(!s->closed&&s->headers_ready&&!s->server_claimed){
            s->server_claimed=1;
            return s->id;
        }
    }
    return -2;
}

int mq_http_fields(mq_engine *p,int64_t id,uint8_t *out,size_t cap){
    mq_stream *s=find_stream(p,id);
    if(!s||s->failed||p->h3_mode!=5)return -1;
    if(!s->headers_ready)return s->closed?-1:0;
    if(out){
        if(s->fields_len>cap)return -1;
        memcpy(out,s->fields,s->fields_len);
    }
    return (int)s->fields_len;
}

int mq_http_cancel(mq_engine *p,int64_t id){
    if(!p||p->h3_mode!=5)return -1;
    nghttp3_conn_shutdown_stream_write(p->h3,id);
    (void)nghttp3_conn_shutdown_stream_read(p->h3,id);
    return mq_abort(p,id,NGHTTP3_H3_REQUEST_CANCELLED);
}

int64_t mq_http_submit(mq_engine *p,int64_t id,const uint8_t *fields,size_t size,
                       const uint8_t *body,size_t len){
    if(!p||p->h3_mode!=5||mq_ready(p)!=1||!size||size>65536||!fields||
       (len&&!body)||p->tx_mem>p->tx_limit||len>(p->tx_limit-p->tx_mem)/2)return -1;
    if(mq_h3_bind(p))return -1;
    size_t count=0;
    nghttp3_nv *nv=calloc(size/4+1,sizeof(*nv));
    if(!nv)return -1;
    while(size){
        if(size<4)goto bad;
        size_t n=(fields[0]<<8)|fields[1],v=(fields[2]<<8)|fields[3];
        if(!n||n+v>size-4)goto bad;
        nv[count++]=(nghttp3_nv){.name=(uint8_t*)fields+4,.namelen=n,
            .value=(uint8_t*)fields+4+n,.valuelen=v,.flags=NGHTTP3_NV_FLAG_NEVER_INDEX};
        fields+=4+n+v;size-=4+n+v;
    }
    if(!p->server){
        id=mq_open(p,0);
        if(id<0){free(nv);return id;}
    }
    mq_stream *s=find_stream(p,id);
    if(!s||s->submitted||s->closed||(p->server&&!s->server_claimed))goto bad;
    s->h3=1;
    if(len){
        s->doh_request=malloc(len);
        if(!s->doh_request)goto cancel;
        memcpy(s->doh_request,body,len);
        s->doh_request_len=len;p->tx_mem+=len;
    }
    nghttp3_data_reader dr={.read_data=doh_body};
    int rv=p->server?nghttp3_conn_submit_response(p->h3,id,nv,count,len?&dr:NULL):
                     nghttp3_conn_submit_request(p->h3,id,nv,count,len?&dr:NULL,NULL);
    if(rv)goto cancel;
    s->submitted=1;
    free(nv);
    return id;
cancel:
    mq_http_cancel(p,id);
bad:
    free(nv);
    return -1;
}

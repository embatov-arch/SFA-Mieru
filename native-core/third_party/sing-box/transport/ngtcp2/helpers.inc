static void mq_debug_log(
    void *user_data, const char *format, ...)
{
    (void)user_data;
    va_list args;
    va_start(args, format);
    vfprintf(stderr, format, args);
    va_end(args);
    fputc('\n', stderr);
}

static uint64_t mq_now(void)

{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);

    return (uint64_t)ts.tv_sec * NGTCP2_SECONDS +
           (uint64_t)ts.tv_nsec;
}

static ngtcp2_conn *mq_get_conn(
    ngtcp2_crypto_conn_ref *ref)
{
    mq_probe *p = ref->user_data;
    return p->conn;
}

static void mq_rand(
    uint8_t *dest, size_t len,
    const ngtcp2_rand_ctx *ctx)
{
    (void)ctx;

    if (RAND_bytes(dest, len) != 1)
        abort();
}

static int mq_new_cid(
    ngtcp2_conn *conn,
    ngtcp2_cid *cid,
    ngtcp2_stateless_reset_token *token,
    size_t len,
    void *user_data)
{
    (void)conn;
    mq_engine *p=user_data;

    if (len > NGTCP2_MAX_CIDLEN)
        return NGTCP2_ERR_CALLBACK_FAILURE;

    cid->datalen = len;

    if (RAND_bytes(cid->data, len) != 1 ||
        RAND_bytes(token->data, sizeof(token->data)) != 1)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    if(p&&p->server_slot&&mq_server_cid_add(p->server_slot,cid)!=0)return NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

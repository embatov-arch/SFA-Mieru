    stage = "TLS context";

    ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx)
        goto done;

    if (ngtcp2_crypto_boringssl_configure_client_context(ctx) != 0)
        goto done;

    if(http3==4){
        SSL_CTX_set_session_cache_mode(ctx,SSL_SESS_CACHE_CLIENT|SSL_SESS_CACHE_NO_INTERNAL_STORE);
        SSL_CTX_sess_set_new_cb(ctx,mq_new_ticket);
    }
    SSL_CTX_set_verify(ctx, insecure ? SSL_VERIFY_NONE : SSL_VERIFY_PEER, NULL);
    if(browser){
        SSL_CTX_set_grease_enabled(ctx,1);
        SSL_CTX_set_permute_extensions(ctx,1);
        static const uint16_t groups[]={SSL_GROUP_X25519_MLKEM768,SSL_GROUP_X25519,
            SSL_GROUP_SECP256R1,SSL_GROUP_SECP384R1};
        if(!SSL_CTX_set1_group_ids(ctx,groups,4))goto done;
    }

    static const uint16_t mq_signature_algorithms[] = {
        SSL_SIGN_ECDSA_SECP256R1_SHA256,
        SSL_SIGN_ED25519,
        SSL_SIGN_RSA_PSS_RSAE_SHA256,
        SSL_SIGN_ECDSA_SECP384R1_SHA384,
        SSL_SIGN_RSA_PSS_RSAE_SHA384,
        SSL_SIGN_ECDSA_SECP521R1_SHA512,
        SSL_SIGN_RSA_PSS_RSAE_SHA512,
        SSL_SIGN_RSA_PKCS1_SHA256,
        SSL_SIGN_RSA_PKCS1_SHA384,
        SSL_SIGN_RSA_PKCS1_SHA512
    };

    if (SSL_CTX_set_verify_algorithm_prefs(
            ctx,
            mq_signature_algorithms,
            sizeof(mq_signature_algorithms) /
            sizeof(mq_signature_algorithms[0])) != 1)
        goto done;

    fprintf(stderr, "TLS_SIGNATURE_ALGORITHMS=OK\n");


    if (!insecure && mq_load_trust(ctx, ca_file) != 1)
        goto done;

    ssl = SSL_new(ctx);
    if (!ssl)
        goto done;

    p->ref.get_conn = mq_get_conn;
    p->ref.user_data = p;

    SSL_set_app_data(ssl, &p->ref);
    SSL_set_connect_state(ssl);

    if (ech_len != 0) {
        if (!ech || !SSL_set1_ech_config_list(ssl,ech,ech_len))
            goto done;
    }


    SSL_set_quic_use_legacy_codepoint(ssl, 0);
    SSL_set_hostflags(ssl, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);

    unsigned char ip[16];
    if (inet_pton(AF_INET, hostname, ip)==1 || inet_pton(AF_INET6, hostname, ip)==1) {
        if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), hostname)!=1)goto done;
    } else if (SSL_set1_host(ssl, hostname)!=1 || SSL_set_tlsext_host_name(ssl, hostname)!=1) {
        goto done;
    }



    if (SSL_set_alpn_protos(ssl, p->alpn, p->alpn[0] + 1) != 0)
        goto done;

    stage = "QUIC connection";

    ngtcp2_callbacks cb = {0};

    cb.client_initial = ngtcp2_crypto_client_initial_cb;
    cb.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    cb.encrypt = ngtcp2_crypto_encrypt_cb;
    cb.decrypt = ngtcp2_crypto_decrypt_cb;
    cb.hp_mask = ngtcp2_crypto_hp_mask_cb;
    cb.recv_retry = ngtcp2_crypto_recv_retry_cb;
    cb.rand = mq_rand;
    cb.get_new_connection_id2 = mq_new_cid;
    cb.get_path_challenge_data2 =
        ngtcp2_crypto_get_path_challenge_data2_cb;
    cb.update_key = ngtcp2_crypto_update_key_cb;
    cb.delete_crypto_aead_ctx =
        ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cb.delete_crypto_cipher_ctx =
        ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cb.version_negotiation =
        ngtcp2_crypto_version_negotiation_cb;

    cb.recv_stream_data = mq_recv_stream;
    cb.recv_datagram = mq_recv_datagram;
    cb.acked_stream_data_offset = mq_acked;
    cb.stream_close = mq_stream_closed;

    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);

    settings.initial_ts = mq_now();
    if (getenv("MQ_DEBUG"))
        settings.log_printf = mq_debug_log;
    settings.cc_algo = cc == 0 ? NGTCP2_CC_ALGO_RENO : cc == 1 ? NGTCP2_CC_ALGO_CUBIC : NGTCP2_CC_ALGO_BBR;
    settings.max_tx_udp_payload_size = 1452 - (p->salamander ? HY2_SALT : 0);
    settings.max_window = p->rx_credit;
    settings.max_stream_window = p->rx_credit;

    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);

    params.initial_max_streams_bidi = 0;
    params.initial_max_streams_uni = http3 == 4 ? 128 : http3 ? 3 : 0;
    params.initial_max_stream_data_bidi_local = 65536;
    params.initial_max_stream_data_bidi_remote = 65536;
    params.initial_max_stream_data_uni = http3 == 4 ? 65804 : 65536;
    params.initial_max_data = 1048576;
    params.max_datagram_frame_size = 1452;
    params.max_idle_timeout = 30 * NGTCP2_SECONDS;

    if(mq_apply_options(p,&settings,&params,&opts))goto done;
    ngtcp2_cid scid = {0};
    ngtcp2_cid dcid = {0};

    scid.datalen = 8;
    dcid.datalen = 8;

    if (RAND_bytes(scid.data, scid.datalen) != 1 ||
        RAND_bytes(dcid.data, dcid.datalen) != 1)
        goto done;

    rv = ngtcp2_conn_client_new(
        &p->conn, &dcid, &scid, &path,
        NGTCP2_PROTO_VER_V1,
        &cb, &settings, &params, NULL, p
    );

    if (rv != 0)
        goto done;

    ngtcp2_conn_set_tls_native_handle(p->conn, ssl);
    if(opts.profile && ngtcp2_conn_set_bbr_profile(p->conn,opts.profile,settings.initial_ts)){rv=-1;goto done;}
    ngtcp2_conn_set_keep_alive_timeout(p->conn, opts.keep);

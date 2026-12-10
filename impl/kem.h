HYDRO_INTERNAL_STATIC_ASSERT(kx_pkbytes, HYDRO_KX_PUBLICKEYBYTES ==
                                             HYDRO_HEADERBYTES + HYDRO_INTERNAL_MLKEM_EKBYTES);
HYDRO_INTERNAL_STATIC_ASSERT(kx_skbytes, HYDRO_KX_SECRETKEYBYTES == HYDRO_HEADERBYTES + 64);
HYDRO_INTERNAL_STATIC_ASSERT(kem_packetbytes, HYDRO_KEM_PACKETBYTES ==
                                                  HYDRO_HEADERBYTES + HYDRO_INTERNAL_MLKEM_CTBYTES);

static bool
hydro_internal_kx_pk_ok(const uint8_t pk[HYDRO_KX_PUBLICKEYBYTES])
{
    HYDRO_INTERNAL_PUBLIC(pk, 1);

    return pk[0] == HYDRO_SUITE_ID &&
           hydro_internal_verdict(hydro_internal_mlkem_ek_ok(&pk[HYDRO_HEADERBYTES]));
}

static bool
hydro_internal_kx_keypair_ok(const hydro_kx_keypair *kp)
{
    return hydro_internal_header_match(kp->sk.bytes, kp->pk) &&
           hydro_internal_kx_pk_ok(kp->pk);
}

static void
hydro_internal_kx_expand_seed(hydro_kx_secret_key *sk, uint8_t ek[HYDRO_INTERNAL_MLKEM_EKBYTES],
                              const uint8_t seed[HYDRO_SEEDBYTES])
{
    hydro_internal_expand_seed(sk->bytes, 64, seed, "kx_kgen_", "kx_kid__");
    hydro_internal_mlkem_keygen(ek, &sk->bytes[HYDRO_HEADERBYTES]);
}

static void
hydro_internal_kx_encaps(uint8_t       ct[HYDRO_INTERNAL_MLKEM_CTBYTES],
                         uint8_t       ss[HYDRO_INTERNAL_MLKEM_SSBYTES],
                         const uint8_t ek[HYDRO_INTERNAL_MLKEM_EKBYTES])
{
    uint8_t m[32];

    hydro_random_buf(m, sizeof m);
    hydro_internal_mlkem_encaps(ct, ss, ek, m);
    hydro_internal_wipe(m, sizeof m);
}

void
hydro_kx_keygen_deterministic(hydro_kx_keypair *static_kp, const uint8_t seed[HYDRO_SEEDBYTES])
{
    if (static_kp == NULL || seed == NULL) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    hydro_internal_kx_expand_seed(&static_kp->sk, &static_kp->pk[HYDRO_HEADERBYTES], seed);
    hydro_internal_memcpy(static_kp->pk, static_kp->sk.bytes, HYDRO_HEADERBYTES);
}

void
hydro_kx_keygen(hydro_kx_keypair *static_kp)
{
    uint8_t seed[HYDRO_SEEDBYTES];

    if (static_kp == NULL) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    hydro_random_buf(seed, sizeof seed);
    hydro_kx_keygen_deterministic(static_kp, seed);
    hydro_internal_wipe(seed, sizeof seed);
}

int
hydro_kx_sk_to_keypair(hydro_kx_keypair *kp, const hydro_kx_secret_key *sk)
{
    uint8_t sk_bytes[HYDRO_KX_SECRETKEYBYTES];

    if (kp == NULL || sk == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    hydro_internal_memcpy(sk_bytes, sk->bytes, sizeof sk_bytes);
    HYDRO_INTERNAL_WIPE_OBJECT(kp);
    if (sk_bytes[0] != HYDRO_SUITE_ID) {
        hydro_internal_wipe(sk_bytes, sizeof sk_bytes);
        return -1;
    }
    hydro_internal_memcpy(kp->pk, sk_bytes, HYDRO_HEADERBYTES);
    hydro_internal_mlkem_keygen(&kp->pk[HYDRO_HEADERBYTES], &sk_bytes[HYDRO_HEADERBYTES]);
    hydro_internal_memcpy(kp->sk.bytes, sk_bytes, sizeof sk_bytes);
    hydro_internal_wipe(sk_bytes, sizeof sk_bytes);

    return 0;
}

void
hydro_kx_set_key_id(hydro_kx_keypair *kp, uint32_t key_id)
{
    if (kp == NULL) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    hydro_header_set_key_id(kp->pk, key_id);
    hydro_header_set_key_id(kp->sk.bytes, key_id);
}

int
hydro_kx_pk_validate(const uint8_t *pk, size_t pk_len)
{
    if (pk == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (pk_len != HYDRO_KX_PUBLICKEYBYTES) {
        return -1;
    }
    return hydro_internal_kx_pk_ok(hydro_internal_in(pk, HYDRO_KX_PUBLICKEYBYTES)) ? 0 : -1;
}

static HYDRO_INTERNAL_NOINLINE void
hydro_internal_kem_setup(hydro_session *session, const uint8_t ss[HYDRO_INTERNAL_MLKEM_SSBYTES],
                         const char    ctx[HYDRO_CONTEXTBYTES],
                         const uint8_t pk[HYDRO_KX_PUBLICKEYBYTES],
                         const uint8_t packet[HYDRO_KEM_PACKETBYTES])
{
    uint8_t block[HYDRO_INTERNAL_INITBYTES + 32 + HYDRO_INTERNAL_MLKEM_CTBYTES];

    hydro_internal_init_block(block, pk, HYDRO_INTERNAL_MODE_KEM, ctx);
    hydro_internal_mlkem_h(&block[HYDRO_INTERNAL_INITBYTES], pk, HYDRO_KX_PUBLICKEYBYTES);
    hydro_internal_memcpy(&block[HYDRO_INTERNAL_INITBYTES + 32], &packet[HYDRO_HEADERBYTES],
                          HYDRO_INTERNAL_MLKEM_CTBYTES);
    hydro_internal_session_setup(session, ss, HYDRO_INTERNAL_MLKEM_SSBYTES, block, sizeof block,
                                 true);
}

int
hydro_kem_encaps(hydro_session *session, uint8_t packet[HYDRO_KEM_PACKETBYTES],
                 const char ctx[HYDRO_CONTEXTBYTES], const uint8_t peer_pk[HYDRO_KX_PUBLICKEYBYTES])
{
    uint8_t ss[HYDRO_INTERNAL_MLKEM_SSBYTES];

    if (session == NULL || packet == NULL || ctx == NULL || peer_pk == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (!hydro_internal_kx_pk_ok(peer_pk)) {
        hydro_session_wipe(session);
        hydro_internal_wipe(packet, HYDRO_KEM_PACKETBYTES);
        return -1;
    }
    hydro_internal_memcpy(packet, peer_pk, HYDRO_HEADERBYTES);
    hydro_internal_kx_encaps(&packet[HYDRO_HEADERBYTES], ss, &peer_pk[HYDRO_HEADERBYTES]);
    hydro_internal_kem_setup(session, ss, ctx, peer_pk, packet);
    hydro_internal_wipe(ss, sizeof ss);

    return 0;
}

int
hydro_kem_decaps(hydro_session *session, const uint8_t *packet, size_t packet_len,
                 const char ctx[HYDRO_CONTEXTBYTES], const hydro_kx_keypair *kp)
{
    const uint8_t *in;
    uint8_t        ss[HYDRO_INTERNAL_MLKEM_SSBYTES];

    if (session == NULL || packet == NULL || ctx == NULL || kp == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (packet_len != HYDRO_KEM_PACKETBYTES) {
        return -1;
    }
    in = hydro_internal_in(packet, HYDRO_KEM_PACKETBYTES);
    if (!hydro_internal_kx_keypair_ok(kp) || !hydro_internal_header_match(in, kp->pk)) {
        hydro_session_wipe(session);
        return -1;
    }
    hydro_internal_mlkem_decaps(ss, &in[HYDRO_HEADERBYTES], &kp->pk[HYDRO_HEADERBYTES],
                                &kp->sk.bytes[HYDRO_HEADERBYTES]);
    hydro_internal_kem_setup(session, ss, ctx, kp->pk, in);
    hydro_internal_wipe(ss, sizeof ss);

    return 0;
}

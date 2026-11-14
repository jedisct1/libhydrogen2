HYDRO_INTERNAL_STATIC_ASSERT(kx_pkbytes, HYDRO_KX_PUBLICKEYBYTES ==
                                             HYDRO_HEADERBYTES + HYDRO_INTERNAL_MLKEM_EKBYTES);
HYDRO_INTERNAL_STATIC_ASSERT(kx_skbytes, HYDRO_KX_SECRETKEYBYTES == HYDRO_HEADERBYTES + 64);

static bool
hydro_internal_kx_pk_ok(const uint8_t pk[HYDRO_KX_PUBLICKEYBYTES])
{
    return pk[0] == HYDRO_SUITE_ID &&
           hydro_internal_verdict(hydro_internal_mlkem_ek_ok(&pk[HYDRO_HEADERBYTES]));
}

static void
hydro_internal_kx_expand_seed(hydro_kx_secret_key *sk, uint8_t ek[HYDRO_INTERNAL_MLKEM_EKBYTES],
                              const uint8_t seed[HYDRO_SEEDBYTES])
{
    hydro_internal_expand_seed(sk->bytes, 64, seed, "kx_kgen_", "kx_kid__");
    hydro_internal_mlkem_keygen(ek, &sk->bytes[HYDRO_HEADERBYTES]);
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

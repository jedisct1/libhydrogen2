HYDRO_INTERNAL_STATIC_ASSERT(kx_pkbytes, HYDRO_KX_PUBLICKEYBYTES ==
                                             HYDRO_HEADERBYTES + HYDRO_INTERNAL_MLKEM_EKBYTES);
HYDRO_INTERNAL_STATIC_ASSERT(kx_skbytes, HYDRO_KX_SECRETKEYBYTES == HYDRO_HEADERBYTES + 64);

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

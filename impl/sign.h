/* The digest is stored in the secret key, to notice if it was damaged. */
static void
hydro_internal_sign_public(uint8_t pk[HYDRO_SIGN_PUBLICKEYBYTES], uint8_t pk_digest[32],
                           const uint8_t header[HYDRO_HEADERBYTES], const uint8_t sk_seed[32])
{
    hydro_internal_memcpy(pk, header, HYDRO_HEADERBYTES);
    hydro_internal_uov_public(&pk[HYDRO_HEADERBYTES], &pk[HYDRO_INTERNAL_UOV_PK_P3], sk_seed);
    hydro_internal_uov_pk_digest(pk_digest, &pk[HYDRO_HEADERBYTES], &pk[HYDRO_INTERNAL_UOV_PK_P3]);
}

void
hydro_sign_keygen_deterministic(hydro_sign_keypair *kp, const uint8_t seed[HYDRO_SEEDBYTES])
{
    uint8_t *sk;

    if (kp == NULL || seed == NULL) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    sk = kp->sk.bytes;
    hydro_internal_expand_seed(sk, 32, seed, "sig_kgen", "sig_kid_");
    hydro_internal_sign_public(kp->pk, &sk[HYDRO_HEADERBYTES + 32], sk, &sk[HYDRO_HEADERBYTES]);
}

void
hydro_sign_keygen(hydro_sign_keypair *kp)
{
    uint8_t seed[HYDRO_SEEDBYTES];

    if (kp == NULL) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    hydro_random_buf(seed, sizeof seed);
    hydro_sign_keygen_deterministic(kp, seed);
    hydro_internal_wipe(seed, sizeof seed);
}

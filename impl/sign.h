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

int
hydro_sign_sk_to_keypair(hydro_sign_keypair *kp, const hydro_sign_secret_key *sk)
{
    uint8_t sk_bytes[HYDRO_SIGN_SECRETKEYBYTES];
    uint8_t pk_digest[32];
    bool    ok = false;

    if (kp == NULL || sk == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    hydro_internal_memcpy(sk_bytes, sk->bytes, sizeof sk_bytes);
    if (sk_bytes[0] == HYDRO_SUITE_ID) {
        hydro_internal_sign_public(kp->pk, pk_digest, sk_bytes, &sk_bytes[HYDRO_HEADERBYTES]);
        ok = hydro_internal_verdict(hydro_internal_ct_equal(
            pk_digest, &sk_bytes[HYDRO_HEADERBYTES + 32], sizeof pk_digest));
    }
    if (ok) {
        hydro_internal_memcpy(kp->sk.bytes, sk_bytes, sizeof sk_bytes);
    } else {
        HYDRO_INTERNAL_WIPE_OBJECT(kp);
    }
    hydro_internal_wipe(sk_bytes, sizeof sk_bytes);

    return ok ? 0 : -1;
}

void
hydro_sign_set_key_id(hydro_sign_keypair *kp, uint32_t key_id)
{
    if (kp == NULL) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    hydro_header_set_key_id(kp->pk, key_id);
    hydro_header_set_key_id(kp->sk.bytes, key_id);
}

static void
hydro_internal_sign_hash(uint8_t msg_digest[HYDRO_INTERNAL_UOV_MSGDIGESTBYTES],
                         const uint8_t *__counted_by(mlen) m, size_t mlen,
                         const char ctx[HYDRO_CONTEXTBYTES])
{
    uint64_t st[25];

    hydro_internal_unkeyed_setup(st, HYDRO_INTERNAL_MODE_HASH_UNKEYED, ctx);
    hydro_internal_deck_absorb(st, m, mlen, HYDRO_INTERNAL_TRAILER_EMPTY);
    hydro_internal_deck_squeeze_final(st, msg_digest, HYDRO_INTERNAL_UOV_MSGDIGESTBYTES);
}

/* Only copies the signature if it's valid. If not, `csig` is filled with zeros. */
static int
hydro_internal_sign_release(uint8_t csig[HYDRO_SIGN_BYTES], uint8_t candidate[HYDRO_SIGN_BYTES],
                            const uint8_t sk[HYDRO_SIGN_SECRETKEYBYTES],
                            const uint8_t msg_digest[HYDRO_INTERNAL_UOV_MSGDIGESTBYTES],
                            int           counter)
{
    const bool ok = counter >= 0 &&
                    hydro_internal_verdict(hydro_internal_uov_check(candidate, sk, msg_digest,
                                                                    (uint8_t) counter));

    if (ok) {
        hydro_internal_memcpy(csig, candidate, HYDRO_SIGN_BYTES);
    } else {
        hydro_internal_memset(csig, 0, HYDRO_SIGN_BYTES);
        hydro_internal_wipe(candidate, HYDRO_SIGN_BYTES);
    }
    return ok ? 0 : -1;
}

/* The message is hashed twice, in case something goes wrong with the first digest. */
static int
hydro_internal_sign_message(uint8_t csig[HYDRO_SIGN_BYTES], const uint8_t *__counted_by(mlen) m,
                            size_t mlen, const char ctx[HYDRO_CONTEXTBYTES],
                            const uint8_t sk[HYDRO_SIGN_SECRETKEYBYTES],
                            const uint8_t *_Nullable
                            __counted_by_or_null(HYDRO_INTERNAL_UOV_OP1SBYTES) o_p1_s)
{
    uint8_t candidate[HYDRO_SIGN_BYTES];
    uint8_t msg_digest[HYDRO_INTERNAL_UOV_MSGDIGESTBYTES];
    int     counter;

    hydro_internal_sign_hash(msg_digest, m, mlen, ctx);
    counter = sk[0] == HYDRO_SUITE_ID
                  ? hydro_internal_uov_create(candidate, sk, msg_digest, o_p1_s)
                  : -1;
    hydro_internal_sign_hash(msg_digest, m, mlen, ctx);

    return hydro_internal_sign_release(csig, candidate, sk, msg_digest, counter);
}

int
hydro_sign_create(uint8_t csig[HYDRO_SIGN_BYTES], const void *m, size_t mlen,
                  const char ctx[HYDRO_CONTEXTBYTES], const hydro_sign_secret_key *sk)
{
    if (csig == NULL || (m == NULL && mlen > 0) || ctx == NULL || sk == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    return hydro_internal_sign_message(csig, hydro_internal_in(m, mlen), mlen, ctx, sk->bytes,
                                       NULL);
}

static int
hydro_internal_sign_verify(const uint8_t *csig,
                           const uint8_t msg_digest[HYDRO_INTERNAL_UOV_MSGDIGESTBYTES],
                           const uint8_t *pks, size_t pk_count)
{
    const uint8_t *const in = hydro_internal_in(csig, HYDRO_SIGN_BYTES);
    const uint8_t *const ring = hydro_internal_in(pks, pk_count * HYDRO_SIGN_PUBLICKEYBYTES);
    const uint8_t       *pk;
    uint8_t              pk_digest[32];
    uint8_t              target[HYDRO_INTERNAL_GFVEC_BYTES];
    uint8_t              y[HYDRO_INTERNAL_GFVEC_BYTES];
    size_t               i;

    for (i = 0; i < pk_count; i++) {
        pk = &ring[i * HYDRO_SIGN_PUBLICKEYBYTES];
        if (!hydro_internal_header_match(in, pk)) {
            continue;
        }
        hydro_internal_uov_pk_digest(pk_digest, &pk[HYDRO_HEADERBYTES],
                                     &pk[HYDRO_INTERNAL_UOV_PK_P3]);
        hydro_internal_uov_target(target, pk, pk_digest, msg_digest,
                                  &in[HYDRO_INTERNAL_UOV_SIG_SALT]);
        hydro_internal_uov_evaluate(y, &in[HYDRO_INTERNAL_UOV_SIG_W], &pk[HYDRO_HEADERBYTES],
                                    &pk[HYDRO_INTERNAL_UOV_PK_P3]);
        if (hydro_internal_ct_equal(y, target, sizeof y) == 1U) {
            return 0;
        }
    }
    return -1;
}

int
hydro_sign_verify_keyring(const uint8_t *csig, size_t csig_len, const void *m, size_t mlen,
                          const char ctx[HYDRO_CONTEXTBYTES], const uint8_t *pks, size_t pk_count)
{
    uint8_t msg_digest[HYDRO_INTERNAL_UOV_MSGDIGESTBYTES];

    if (csig == NULL || (m == NULL && mlen > 0) || ctx == NULL || pks == NULL ||
        !hydro_internal_count_ok(pk_count, HYDRO_SIGN_PUBLICKEYBYTES)) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (csig_len != HYDRO_SIGN_BYTES) {
        return -1;
    }
    hydro_internal_sign_hash(msg_digest, hydro_internal_in(m, mlen), mlen, ctx);

    return hydro_internal_sign_verify(csig, msg_digest, pks, pk_count);
}

int
hydro_sign_verify(const uint8_t *csig, size_t csig_len, const void *m, size_t mlen,
                  const char ctx[HYDRO_CONTEXTBYTES], const uint8_t pk[HYDRO_SIGN_PUBLICKEYBYTES])
{
    return hydro_sign_verify_keyring(csig, csig_len, m, mlen, ctx, pk, 1);
}

int
hydro_sign_init(hydro_sign_state *state, const char ctx[HYDRO_CONTEXTBYTES])
{
    if (state == NULL || ctx == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    HYDRO_INTERNAL_WIPE_OBJECT(state);
    hydro_internal_unkeyed_setup(state->hash_st.root_st, HYDRO_INTERNAL_MODE_HASH_UNKEYED, ctx);
    hydro_internal_hash_start(&state->hash_st);

    return 0;
}

int
hydro_sign_update(hydro_sign_state *state, const void *m, size_t mlen)
{
    if (state == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    return hydro_hash_update(&state->hash_st, m, mlen);
}

int
hydro_sign_final_create(hydro_sign_state *state, uint8_t csig[HYDRO_SIGN_BYTES],
                        const hydro_sign_secret_key *sk)
{
    uint8_t candidate[HYDRO_SIGN_BYTES];
    uint8_t msg_digest[HYDRO_INTERNAL_UOV_MSGDIGESTBYTES];
    int     counter;

    if (state == NULL || csig == NULL || sk == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (state->hash_st.initialized != 1) {
        return HYDRO_INTERNAL_MISUSE(BAD_STATE);
    }
    hydro_internal_hash_finish(&state->hash_st, msg_digest, sizeof msg_digest);
    counter = sk->bytes[0] == HYDRO_SUITE_ID
                  ? hydro_internal_uov_create(candidate, sk->bytes, msg_digest, NULL)
                  : -1;

    return hydro_internal_sign_release(csig, candidate, sk->bytes, msg_digest, counter);
}

int
hydro_sign_final_verify_keyring(hydro_sign_state *state, const uint8_t *csig, size_t csig_len,
                                const uint8_t *pks, size_t pk_count)
{
    uint8_t msg_digest[HYDRO_INTERNAL_UOV_MSGDIGESTBYTES];

    if (state == NULL || csig == NULL || pks == NULL ||
        !hydro_internal_count_ok(pk_count, HYDRO_SIGN_PUBLICKEYBYTES)) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (csig_len != HYDRO_SIGN_BYTES) {
        return -1;
    }
    if (state->hash_st.initialized != 1) {
        return HYDRO_INTERNAL_MISUSE(BAD_STATE);
    }
    hydro_internal_hash_finish(&state->hash_st, msg_digest, sizeof msg_digest);

    return hydro_internal_sign_verify(csig, msg_digest, pks, pk_count);
}

int
hydro_sign_final_verify(hydro_sign_state *state, const uint8_t *csig, size_t csig_len,
                        const uint8_t pk[HYDRO_SIGN_PUBLICKEYBYTES])
{
    return hydro_sign_final_verify_keyring(state, csig, csig_len, pk, 1);
}

#ifndef HYDRO_NO_UOV_EXPANDED

int
hydro_sign_expand_pk(hydro_sign_pk_expanded *exp_pk, const uint8_t pk[HYDRO_SIGN_PUBLICKEYBYTES])
{
    hydro_internal_uov_stream stream;

    if (exp_pk == NULL || pk == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (pk[0] != HYDRO_SUITE_ID) {
        HYDRO_INTERNAL_WIPE_OBJECT(exp_pk);
        return -1;
    }
    hydro_internal_memcpy(exp_pk->header, pk, HYDRO_HEADERBYTES);
    hydro_internal_uov_pk_digest(exp_pk->pk_digest, &pk[HYDRO_HEADERBYTES],
                                 &pk[HYDRO_INTERNAL_UOV_PK_P3]);
    hydro_internal_uov_stream_start(&stream, &pk[HYDRO_HEADERBYTES]);
    hydro_internal_uov_stream_read(&stream, exp_pk->p123,
                                   HYDRO_INTERNAL_UOV_P1BYTES + HYDRO_INTERNAL_UOV_P2BYTES, 0);
    hydro_internal_memcpy(&exp_pk->p123[HYDRO_INTERNAL_UOV_P1BYTES + HYDRO_INTERNAL_UOV_P2BYTES],
                          &pk[HYDRO_INTERNAL_UOV_PK_P3], HYDRO_INTERNAL_UOV_P3BYTES);
    exp_pk->initialized = 1;

    return 0;
}

int
hydro_sign_expand_sk(hydro_sign_sk_expanded *exp_sk, const hydro_sign_secret_key *sk)
{
    hydro_internal_uov_stream stream;
    uint8_t                   pk_seed[HYDRO_INTERNAL_UOV_PKSEEDBYTES];
    uint8_t                   pk_digest[32];
    uint8_t                  *o;
    uint8_t                  *p1;
    uint8_t                  *s;
    bool                      ok = false;

    if (exp_sk == NULL || sk == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    o  = exp_sk->o_p1_s;
    p1 = &exp_sk->o_p1_s[HYDRO_INTERNAL_UOV_SK_P1];
    s  = &exp_sk->o_p1_s[HYDRO_INTERNAL_UOV_SK_S];

    if (sk->bytes[0] == HYDRO_SUITE_ID) {
        /* P3 is only needed to check the key, and `s` is large enough for it. */
        hydro_internal_uov_public(pk_seed, s, &sk->bytes[HYDRO_INTERNAL_UOV_SK_SEED]);
        hydro_internal_uov_pk_digest(pk_digest, pk_seed, s);
        ok = hydro_internal_verdict(
            hydro_internal_ct_equal(pk_digest, &sk->bytes[HYDRO_INTERNAL_UOV_SK_DIGEST],
                                    sizeof pk_digest));
    }
    if (ok) {
        hydro_internal_memcpy(exp_sk->header, sk->bytes, HYDRO_HEADERBYTES);
        hydro_internal_memcpy(exp_sk->sk_seed, &sk->bytes[HYDRO_INTERNAL_UOV_SK_SEED], 32);
        hydro_internal_memcpy(exp_sk->pk_digest, &sk->bytes[HYDRO_INTERNAL_UOV_SK_DIGEST], 32);
        hydro_internal_uov_expand_seed(pk_seed, o, exp_sk->sk_seed);
        hydro_internal_uov_stream_start(&stream, pk_seed);
        hydro_internal_uov_stream_read(&stream, p1,
                                       HYDRO_INTERNAL_UOV_P1BYTES + HYDRO_INTERNAL_UOV_P2BYTES, 0);
        hydro_internal_uov_expand_s(s, p1, o);
        exp_sk->initialized = 1;
    } else {
        HYDRO_INTERNAL_WIPE_OBJECT(exp_sk);
    }
    return ok ? 0 : -1;
}

int
hydro_sign_create_expanded(uint8_t csig[HYDRO_SIGN_BYTES], const void *m, size_t mlen,
                           const char ctx[HYDRO_CONTEXTBYTES], const hydro_sign_sk_expanded *exp_sk)
{
    uint8_t sk[HYDRO_SIGN_SECRETKEYBYTES];
    int     ret;

    if (csig == NULL || (m == NULL && mlen > 0) || ctx == NULL || exp_sk == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (exp_sk->initialized != 1) {
        return HYDRO_INTERNAL_MISUSE(BAD_STATE);
    }
    hydro_internal_memcpy(sk, exp_sk->header, HYDRO_HEADERBYTES);
    hydro_internal_memcpy(&sk[HYDRO_INTERNAL_UOV_SK_SEED], exp_sk->sk_seed, 32);
    hydro_internal_memcpy(&sk[HYDRO_INTERNAL_UOV_SK_DIGEST], exp_sk->pk_digest, 32);
    ret = hydro_internal_sign_message(csig, hydro_internal_in(m, mlen), mlen, ctx, sk,
                                      exp_sk->o_p1_s);
    hydro_internal_wipe(sk, sizeof sk);

    return ret;
}

int
hydro_sign_verify_expanded(const uint8_t *csig, size_t csig_len, const void *m, size_t mlen,
                           const char                    ctx[HYDRO_CONTEXTBYTES],
                           const hydro_sign_pk_expanded *exp_pk)
{
    const uint8_t *in;
    uint8_t        msg_digest[HYDRO_INTERNAL_UOV_MSGDIGESTBYTES];
    uint8_t        target[HYDRO_INTERNAL_GFVEC_BYTES];
    uint8_t        y[HYDRO_INTERNAL_GFVEC_BYTES];

    if (csig == NULL || (m == NULL && mlen > 0) || ctx == NULL || exp_pk == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (csig_len != HYDRO_SIGN_BYTES) {
        return -1;
    }
    if (exp_pk->initialized != 1) {
        return HYDRO_INTERNAL_MISUSE(BAD_STATE);
    }
    in = hydro_internal_in(csig, HYDRO_SIGN_BYTES);
    if (!hydro_internal_header_match(in, exp_pk->header)) {
        return -1;
    }
    hydro_internal_sign_hash(msg_digest, hydro_internal_in(m, mlen), mlen, ctx);
    hydro_internal_uov_target(target, exp_pk->header, exp_pk->pk_digest, msg_digest,
                              &in[HYDRO_INTERNAL_UOV_SIG_SALT]);
    hydro_internal_uov_evaluate_expanded(y, &in[HYDRO_INTERNAL_UOV_SIG_W], exp_pk->p123);

    return hydro_internal_ct_equal(y, target, sizeof y) == 1U ? 0 : -1;
}

#endif /* !HYDRO_NO_UOV_EXPANDED */

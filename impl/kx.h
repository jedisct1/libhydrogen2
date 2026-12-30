/*
 * Both sides absorb the same things in `hs`.
 * It gets a new key every time a pre-shared key or a KEM secret is added.
 */

#define HYDRO_INTERNAL_PATTERN_N  0x01
#define HYDRO_INTERNAL_PATTERN_NK 0x02
#define HYDRO_INTERNAL_PATTERN_KK 0x03
#define HYDRO_INTERNAL_PATTERN_XX 0x04
#define HYDRO_INTERNAL_PATTERN_NN 0x05

#define HYDRO_INTERNAL_STEP_NK_3  0x11
#define HYDRO_INTERNAL_STEP_KK_3  0x21
#define HYDRO_INTERNAL_STEP_XX_3A 0x31
#define HYDRO_INTERNAL_STEP_XX_3B 0x32
#define HYDRO_INTERNAL_STEP_XX_5  0x33
#define HYDRO_INTERNAL_STEP_XX_4  0x34
#define HYDRO_INTERNAL_STEP_NN_3  0x41

#define HYDRO_INTERNAL_CTBYTES         HYDRO_INTERNAL_MLKEM_CTBYTES
#define HYDRO_INTERNAL_EKBYTES         HYDRO_INTERNAL_MLKEM_EKBYTES
#define HYDRO_INTERNAL_SSBYTES         HYDRO_INTERNAL_MLKEM_SSBYTES
#define HYDRO_INTERNAL_KEYIDBYTES      (HYDRO_HEADERBYTES - 1)
#define HYDRO_INTERNAL_KK_PAYLOADBYTES (HYDRO_INTERNAL_KEYIDBYTES + HYDRO_INTERNAL_EKBYTES)

HYDRO_INTERNAL_STATIC_ASSERT(kx_n_packet1,
                             HYDRO_KX_N_PACKET1BYTES == HYDRO_KEM_PACKETBYTES + HYDRO_TAGBYTES);
HYDRO_INTERNAL_STATIC_ASSERT(kx_nk_packet1,
                             HYDRO_KX_NK_PACKET1BYTES ==
                                 HYDRO_KEM_PACKETBYTES + HYDRO_INTERNAL_EKBYTES + HYDRO_TAGBYTES);
HYDRO_INTERNAL_STATIC_ASSERT(kx_nk_packet2,
                             HYDRO_KX_NK_PACKET2BYTES == HYDRO_INTERNAL_CTBYTES + HYDRO_TAGBYTES);
HYDRO_INTERNAL_STATIC_ASSERT(kx_kk_packet1,
                             HYDRO_KX_KK_PACKET1BYTES ==
                                 HYDRO_KEM_PACKETBYTES + HYDRO_INTERNAL_KEYIDBYTES +
                                 HYDRO_INTERNAL_EKBYTES + HYDRO_TAGBYTES);
HYDRO_INTERNAL_STATIC_ASSERT(kx_kk_packet2,
                             HYDRO_KX_KK_PACKET2BYTES ==
                                 2 * HYDRO_INTERNAL_CTBYTES + HYDRO_TAGBYTES);
HYDRO_INTERNAL_STATIC_ASSERT(kx_xx_packet1,
                             HYDRO_KX_XX_PACKET1BYTES ==
                                 HYDRO_HEADERBYTES + HYDRO_INTERNAL_EKBYTES + HYDRO_TAGBYTES);
HYDRO_INTERNAL_STATIC_ASSERT(kx_xx_packet2,
                             HYDRO_KX_XX_PACKET2BYTES ==
                                 HYDRO_INTERNAL_CTBYTES + HYDRO_KX_PUBLICKEYBYTES + HYDRO_TAGBYTES);
HYDRO_INTERNAL_STATIC_ASSERT(kx_xx_packet3, HYDRO_KX_XX_PACKET3BYTES == HYDRO_KX_XX_PACKET2BYTES);
HYDRO_INTERNAL_STATIC_ASSERT(kx_xx_packet4,
                             HYDRO_KX_XX_PACKET4BYTES == HYDRO_INTERNAL_CTBYTES + HYDRO_TAGBYTES);
HYDRO_INTERNAL_STATIC_ASSERT(kx_nn_packet1, HYDRO_KX_NN_PACKET1BYTES == HYDRO_KX_XX_PACKET1BYTES);
HYDRO_INTERNAL_STATIC_ASSERT(kx_nn_packet2, HYDRO_KX_NN_PACKET2BYTES == HYDRO_KX_NK_PACKET2BYTES);
HYDRO_INTERNAL_STATIC_ASSERT(kx_rekey_block, HYDRO_TAGBYTES + 64 <= HYDRO_INTERNAL_BLOCKBYTES);

static void
hydro_internal_kx_start(hydro_session *hs, uint8_t pattern, const char ctx[HYDRO_CONTEXTBYTES])
{
    uint8_t block[1 + 1 + 1 + HYDRO_CONTEXTBYTES];

    block[0] = HYDRO_SUITE_ID;
    block[1] = HYDRO_INTERNAL_MODE_KX;
    block[2] = pattern;
    hydro_internal_copy_label(&block[3], ctx);
    hydro_internal_session_setup(hs, hydro_internal_in(NULL, 0), 0, block, sizeof block, false);
}

/*
 * Starts again from a key made from everything that was absorbed.
 * This reads the output, so something must have just been absorbed.
 */
static void
hydro_internal_kx_rekey(hydro_session *hs, bool is_keyed)
{
    uint8_t derived[32 + 32];

    hydro_internal_extract(derived, sizeof derived, hs->st, HYDRO_TAGBYTES);
    hydro_internal_session_setup(hs, derived, 32, &derived[32], 32, is_keyed);
    hydro_internal_wipe(derived, sizeof derived);
}

static void
hydro_internal_kx_mix_psk(hydro_session                                                 *hs,
                          const uint8_t *_Nullable __counted_by_or_null(HYDRO_KEYBYTES) psk)
{
    uint8_t block[1 + HYDRO_KEYBYTES];

    hydro_internal_memset(block, 0, sizeof block);
    if (psk != NULL) {
        block[0] = 1;
        hydro_internal_memcpy(&block[1], psk, HYDRO_KEYBYTES);
    }
    hydro_session_absorb(hs, block, sizeof block);
    hydro_internal_kx_rekey(hs, psk != NULL);
    hydro_internal_wipe(block, sizeof block);
}

/* Also wipes `ss`. */
static void
hydro_internal_kx_mix_kem(hydro_session *hs, const uint8_t digest[32],
                          const uint8_t ct[HYDRO_INTERNAL_CTBYTES],
                          uint8_t       ss[HYDRO_INTERNAL_SSBYTES])
{
    hydro_session_absorb(hs, digest, 32);
    hydro_session_absorb(hs, ct, HYDRO_INTERNAL_CTBYTES);
    hydro_session_absorb(hs, ss, HYDRO_INTERNAL_SSBYTES);
    hydro_internal_kx_rekey(hs, true);
    hydro_internal_wipe(ss, HYDRO_INTERNAL_SSBYTES);
}

static void
hydro_internal_kx_encaps_to(hydro_session *hs, uint8_t ct[HYDRO_INTERNAL_CTBYTES],
                            const uint8_t digest[32], const uint8_t ek[HYDRO_INTERNAL_EKBYTES])
{
    uint8_t ss[HYDRO_INTERNAL_SSBYTES];

    hydro_internal_kx_encaps(ct, ss, ek);
    hydro_internal_kx_mix_kem(hs, digest, ct, ss);
}

static void
hydro_internal_kx_encaps_static(hydro_session *hs, uint8_t ct[HYDRO_INTERNAL_CTBYTES],
                                const uint8_t pk[HYDRO_KX_PUBLICKEYBYTES])
{
    uint8_t digest[32];

    hydro_internal_mlkem_h(digest, pk, HYDRO_KX_PUBLICKEYBYTES);
    hydro_internal_kx_encaps_to(hs, ct, digest, &pk[HYDRO_HEADERBYTES]);
}

static void
hydro_internal_kx_encaps_ephemeral(hydro_session *hs, uint8_t ct[HYDRO_INTERNAL_CTBYTES],
                                   const uint8_t ek[HYDRO_INTERNAL_EKBYTES])
{
    uint8_t digest[32];

    hydro_internal_mlkem_h(digest, ek, HYDRO_INTERNAL_EKBYTES);
    hydro_internal_kx_encaps_to(hs, ct, digest, ek);
}

static void
hydro_internal_kx_decaps_static(hydro_session *hs, const uint8_t ct[HYDRO_INTERNAL_CTBYTES],
                                const hydro_kx_keypair *kp)
{
    uint8_t digest[32];
    uint8_t ss[HYDRO_INTERNAL_SSBYTES];

    hydro_internal_mlkem_h(digest, kp->pk, HYDRO_KX_PUBLICKEYBYTES);
    hydro_internal_mlkem_decaps(ss, ct, &kp->pk[HYDRO_HEADERBYTES],
                                &kp->sk.bytes[HYDRO_HEADERBYTES]);
    hydro_internal_kx_mix_kem(hs, digest, ct, ss);
}

/* Only the secret key was saved, so the public key has to be computed again. */
static void
hydro_internal_kx_decaps_ephemeral(hydro_session *hs, const uint8_t ct[HYDRO_INTERNAL_CTBYTES],
                                   const hydro_kx_secret_key *sk)
{
    uint8_t ek[HYDRO_INTERNAL_EKBYTES];
    uint8_t digest[32];
    uint8_t ss[HYDRO_INTERNAL_SSBYTES];

    hydro_internal_mlkem_keygen(ek, &sk->bytes[HYDRO_HEADERBYTES]);
    hydro_internal_mlkem_h(digest, ek, sizeof ek);
    hydro_internal_mlkem_decaps(ss, ct, ek, &sk->bytes[HYDRO_HEADERBYTES]);
    hydro_internal_kx_mix_kem(hs, digest, ct, ss);
}

static void
hydro_internal_kx_ephemeral(hydro_kx_secret_key *sk, uint8_t ek[HYDRO_INTERNAL_EKBYTES])
{
    uint8_t seed[HYDRO_SEEDBYTES];

    hydro_random_buf(seed, sizeof seed);
    hydro_internal_kx_expand_seed(sk, ek, seed);
    hydro_internal_wipe(seed, sizeof seed);
}

static void
hydro_internal_kx_tag(hydro_session *hs, uint8_t tag[HYDRO_TAGBYTES])
{
    hydro_session_absorb(hs, hydro_internal_in(NULL, 0), 0);
    hydro_internal_extract(tag, HYDRO_TAGBYTES, hs->st, 0);
}

static bool
hydro_internal_kx_tag_ok(hydro_session *hs, const uint8_t tag[HYDRO_TAGBYTES])
{
    hydro_session_absorb(hs, hydro_internal_in(NULL, 0), 0);

    return hydro_internal_tag_ok(hs->st, tag) == 1U;
}

static void
hydro_internal_kx_encrypt(hydro_session                                        *hs,
                          uint8_t *__counted_by(len + HYDRO_TAGBYTES) buf, size_t len)
{
    hydro_internal_bo_encrypt(hs->st, buf, len, hydro_internal_in(NULL, 0), 0, &buf[len]);
    hydro_internal_session_rewind(hs, HYDRO_TAGBYTES);
}

static int
hydro_internal_kx_finish(hydro_session *hs, hydro_session_pair *pair,
                         const uint8_t tag[HYDRO_TAGBYTES])
{
    const bool ok = hydro_internal_kx_tag_ok(hs, tag);

    if (ok) {
        hydro_internal_split(hs, pair, HYDRO_ROLE_INITIATOR);
    } else {
        hydro_session_pair_wipe(pair);
    }
    hydro_session_wipe(hs);

    return ok ? 0 : -1;
}

/* For the patterns where the Initiator already knows the key of the Responder. */
static void
hydro_internal_kx_start_to(hydro_session *hs, uint8_t pattern,
                           const char     ctx[HYDRO_CONTEXTBYTES],
                           const uint8_t *_Nullable __counted_by_or_null(HYDRO_KEYBYTES) psk,
                           const uint8_t  pk[HYDRO_KX_PUBLICKEYBYTES])
{
    uint8_t digest[32];

    hydro_internal_kx_start(hs, pattern, ctx);
    hydro_internal_mlkem_h(digest, pk, HYDRO_KX_PUBLICKEYBYTES);
    hydro_session_absorb(hs, digest, sizeof digest);
    hydro_session_absorb(hs, pk, HYDRO_HEADERBYTES);
    if (pattern != HYDRO_INTERNAL_PATTERN_KK) {
        hydro_internal_kx_mix_psk(hs, psk);
    }
}

static void
hydro_internal_kx_initiate(hydro_session *hs, uint8_t packet1[HYDRO_KEM_PACKETBYTES],
                           uint8_t pattern, const char ctx[HYDRO_CONTEXTBYTES],
                           const uint8_t *_Nullable __counted_by_or_null(HYDRO_KEYBYTES) psk,
                           const uint8_t  peer_pk[HYDRO_KX_PUBLICKEYBYTES])
{
    hydro_internal_kx_start_to(hs, pattern, ctx, psk, peer_pk);
    hydro_internal_memcpy(packet1, peer_pk, HYDRO_HEADERBYTES);
    hydro_internal_kx_encaps_static(hs, &packet1[HYDRO_HEADERBYTES], peer_pk);
}

/*
 * Finds the right key, and decrypts what comes after the KEM ciphertext.
 * The caller still has to check what was decrypted.
 * If it's not valid, don't try the other keys: the packet was for that one.
 */
static bool
hydro_internal_kx_respond_keyring(hydro_session *hs, uint8_t *__counted_by(len) out, size_t len,
                                  const uint8_t *__counted_by(HYDRO_KEM_PACKETBYTES + len +
                                                              HYDRO_TAGBYTES) packet1,
                                  uint8_t pattern, const char ctx[HYDRO_CONTEXTBYTES],
                                  const uint8_t *_Nullable __counted_by_or_null(HYDRO_KEYBYTES) psk,
                                  const hydro_kx_keypair *static_kps, size_t count)
{
    const hydro_kx_keypair *kps;
    size_t                  i;

    __unsafe
    {
        kps = __unsafe_forge_bidi_indexable(const hydro_kx_keypair *, static_kps,
                                            count * sizeof *static_kps);
    }
    for (i = 0; i < count; i++) {
        if (!hydro_internal_header_match(packet1, kps[i].pk) ||
            !hydro_internal_kx_keypair_ok(&kps[i])) {
            continue;
        }
        hydro_internal_kx_start_to(hs, pattern, ctx, psk, kps[i].pk);
        hydro_internal_kx_decaps_static(hs, &packet1[HYDRO_HEADERBYTES], &kps[i]);
        if (hydro_session_decrypt(hs, out, len, &packet1[HYDRO_KEM_PACKETBYTES],
                                  len + HYDRO_TAGBYTES, NULL, 0) == 0) {
            return true;
        }
    }
    return false;
}

void
hydro_kx_state_wipe(hydro_kx_state *state)
{
    if (state == NULL) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    HYDRO_INTERNAL_WIPE_OBJECT(state);
}

/* The receiver can't reply, so only the session for the sender's messages is kept. */
static void
hydro_internal_kx_n_split(hydro_session *session)
{
    uint8_t unused[32 + HYDRO_SESSION_BINDINGBYTES];

    hydro_internal_split_session(session, session, unused, &unused[32], HYDRO_ROLE_RESPONDER);
    hydro_internal_wipe(unused, sizeof unused);
}

int
hydro_kx_n_1(hydro_session *tx, uint8_t packet1[HYDRO_KX_N_PACKET1BYTES],
             const char ctx[HYDRO_CONTEXTBYTES], const uint8_t psk[HYDRO_KEYBYTES],
             const uint8_t peer_static_pk[HYDRO_KX_PUBLICKEYBYTES])
{
    if (tx == NULL || packet1 == NULL || ctx == NULL || peer_static_pk == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (!hydro_internal_kx_pk_ok(peer_static_pk) ||
        (psk != NULL && psk[0] != HYDRO_SUITE_ID)) {
        hydro_session_wipe(tx);
        hydro_internal_wipe(packet1, HYDRO_KX_N_PACKET1BYTES);
        return -1;
    }
    hydro_internal_kx_initiate(tx, packet1, HYDRO_INTERNAL_PATTERN_N, ctx, psk, peer_static_pk);
    hydro_internal_kx_tag(tx, &packet1[HYDRO_KEM_PACKETBYTES]);
    hydro_internal_kx_n_split(tx);

    return 0;
}

int
hydro_kx_n_2_keyring(hydro_session *rx, const uint8_t *packet1, size_t packet1_len,
                     const char ctx[HYDRO_CONTEXTBYTES], const uint8_t psk[HYDRO_KEYBYTES],
                     const hydro_kx_keypair *static_kps, size_t static_kp_count)
{
    const uint8_t *in;
    uint8_t        nothing[1];

    if (rx == NULL || packet1 == NULL || ctx == NULL || static_kps == NULL ||
        !hydro_internal_count_ok(static_kp_count, sizeof *static_kps)) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (packet1_len != HYDRO_KX_N_PACKET1BYTES) {
        return -1;
    }
    in = hydro_internal_in(packet1, HYDRO_KX_N_PACKET1BYTES);
    /* A tag alone is the same thing as an empty message. */
    if ((psk != NULL && psk[0] != HYDRO_SUITE_ID) ||
        !hydro_internal_kx_respond_keyring(rx, nothing, 0, in, HYDRO_INTERNAL_PATTERN_N, ctx, psk,
                                           static_kps, static_kp_count)) {
        hydro_session_wipe(rx);
        return -1;
    }
    hydro_internal_kx_n_split(rx);

    return 0;
}

int
hydro_kx_n_2(hydro_session *rx, const uint8_t *packet1, size_t packet1_len,
             const char ctx[HYDRO_CONTEXTBYTES], const uint8_t psk[HYDRO_KEYBYTES],
             const hydro_kx_keypair *static_kp)
{
    return hydro_kx_n_2_keyring(rx, packet1, packet1_len, ctx, psk, static_kp, 1);
}

int
hydro_kx_nk_1(hydro_kx_state *state, uint8_t packet1[HYDRO_KX_NK_PACKET1BYTES],
              const char ctx[HYDRO_CONTEXTBYTES], const uint8_t psk[HYDRO_KEYBYTES],
              const uint8_t peer_static_pk[HYDRO_KX_PUBLICKEYBYTES])
{
    if (state == NULL || packet1 == NULL || ctx == NULL || peer_static_pk == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    hydro_kx_state_wipe(state);
    if (!hydro_internal_kx_pk_ok(peer_static_pk) ||
        (psk != NULL && psk[0] != HYDRO_SUITE_ID)) {
        hydro_internal_wipe(packet1, HYDRO_KX_NK_PACKET1BYTES);
        return -1;
    }
    hydro_internal_kx_initiate(&state->hs, packet1, HYDRO_INTERNAL_PATTERN_NK, ctx, psk,
                               peer_static_pk);
    hydro_internal_kx_ephemeral(&state->eph_sk, &packet1[HYDRO_KEM_PACKETBYTES]);
    hydro_internal_kx_encrypt(&state->hs, &packet1[HYDRO_KEM_PACKETBYTES], HYDRO_INTERNAL_EKBYTES);
    state->step = HYDRO_INTERNAL_STEP_NK_3;

    return 0;
}

/* NK and NN answer the same way. */
static void
hydro_internal_kx_nk_reply(hydro_session *hs, hydro_session_pending *pending,
                           uint8_t       packet2[HYDRO_KX_NK_PACKET2BYTES],
                           const uint8_t e_ek[HYDRO_INTERNAL_EKBYTES])
{
    hydro_internal_kx_encaps_ephemeral(hs, packet2, e_ek);
    hydro_internal_kx_tag(hs, &packet2[HYDRO_INTERNAL_CTBYTES]);
    hydro_internal_pending_setup(pending, hs, HYDRO_ROLE_RESPONDER, 1, SIZE_MAX);
    hydro_session_wipe(hs);
}

int
hydro_kx_nk_2_keyring(hydro_session_pending *pending, uint8_t packet2[HYDRO_KX_NK_PACKET2BYTES],
                      const uint8_t *packet1, size_t packet1_len,
                      const char ctx[HYDRO_CONTEXTBYTES], const uint8_t psk[HYDRO_KEYBYTES],
                      const hydro_kx_keypair *static_kps, size_t static_kp_count)
{
    hydro_session  hs;
    const uint8_t *in;
    uint8_t        e_ek[HYDRO_INTERNAL_EKBYTES];

    if (pending == NULL || packet2 == NULL || packet1 == NULL || ctx == NULL ||
        static_kps == NULL || !hydro_internal_count_ok(static_kp_count, sizeof *static_kps)) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (packet1_len != HYDRO_KX_NK_PACKET1BYTES) {
        return -1;
    }
    in = hydro_internal_in(packet1, HYDRO_KX_NK_PACKET1BYTES);
    if ((psk != NULL && psk[0] != HYDRO_SUITE_ID) ||
        !hydro_internal_kx_respond_keyring(&hs, e_ek, sizeof e_ek, in, HYDRO_INTERNAL_PATTERN_NK,
                                           ctx, psk, static_kps, static_kp_count) ||
        !hydro_internal_verdict(hydro_internal_mlkem_ek_ok(e_ek))) {
        hydro_session_wipe(&hs);
        hydro_session_pending_wipe(pending);
        hydro_internal_wipe(packet2, HYDRO_KX_NK_PACKET2BYTES);
        return -1;
    }
    hydro_internal_kx_nk_reply(&hs, pending, packet2, e_ek);

    return 0;
}

int
hydro_kx_nk_2(hydro_session_pending *pending, uint8_t packet2[HYDRO_KX_NK_PACKET2BYTES],
              const uint8_t *packet1, size_t packet1_len, const char ctx[HYDRO_CONTEXTBYTES],
              const uint8_t psk[HYDRO_KEYBYTES], const hydro_kx_keypair *static_kp)
{
    return hydro_kx_nk_2_keyring(pending, packet2, packet1, packet1_len, ctx, psk, static_kp, 1);
}

/*
 * The last step of NK and NN, whose packet 2 has the same layout.
 * This works on a copy, because a bad packet must not change `state`.
 */
static int
hydro_internal_kx_nk_3(hydro_kx_state *_Nullable state, hydro_session_pair *_Nullable pair,
                       const uint8_t *_Nullable packet2, size_t packet2_len, uint8_t step)
{
    hydro_session  hs;
    const uint8_t *in;

    if (state == NULL || pair == NULL || packet2 == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (packet2_len != HYDRO_KX_NK_PACKET2BYTES) {
        return -1;
    }
    if (state->step != step) {
        return HYDRO_INTERNAL_MISUSE(BAD_STATE);
    }
    in = hydro_internal_in(packet2, HYDRO_KX_NK_PACKET2BYTES);
    hs = state->hs;
    hydro_internal_kx_decaps_ephemeral(&hs, in, &state->eph_sk);
    if (hydro_internal_kx_finish(&hs, pair, &in[HYDRO_INTERNAL_CTBYTES]) != 0) {
        return -1;
    }
    hydro_kx_state_wipe(state);

    return 0;
}

int
hydro_kx_nk_3(hydro_kx_state *state, hydro_session_pair *pair, const uint8_t *packet2,
              size_t packet2_len)
{
    return hydro_internal_kx_nk_3(state, pair, packet2, packet2_len, HYDRO_INTERNAL_STEP_NK_3);
}

int
hydro_kx_kk_1(hydro_kx_state *state, uint8_t packet1[HYDRO_KX_KK_PACKET1BYTES],
              const char ctx[HYDRO_CONTEXTBYTES],
              const uint8_t peer_static_pk[HYDRO_KX_PUBLICKEYBYTES],
              const hydro_kx_keypair *static_kp)
{
    uint8_t *payload;
    uint8_t  digest[32];

    if (state == NULL || packet1 == NULL || ctx == NULL || peer_static_pk == NULL ||
        static_kp == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    hydro_kx_state_wipe(state);
    if (!hydro_internal_kx_pk_ok(peer_static_pk) || !hydro_internal_kx_keypair_ok(static_kp)) {
        hydro_internal_wipe(packet1, HYDRO_KX_KK_PACKET1BYTES);
        return -1;
    }
    payload = &packet1[HYDRO_KEM_PACKETBYTES];
    hydro_internal_kx_initiate(&state->hs, packet1, HYDRO_INTERNAL_PATTERN_KK, ctx, NULL,
                               peer_static_pk);
    hydro_internal_memcpy(payload, &static_kp->pk[1], HYDRO_INTERNAL_KEYIDBYTES);
    hydro_internal_kx_ephemeral(&state->eph_sk, &payload[HYDRO_INTERNAL_KEYIDBYTES]);
    hydro_internal_kx_encrypt(&state->hs, payload, HYDRO_INTERNAL_KK_PAYLOADBYTES);
    hydro_internal_mlkem_h(digest, static_kp->pk, HYDRO_KX_PUBLICKEYBYTES);
    hydro_session_absorb(&state->hs, digest, sizeof digest);
    state->step = HYDRO_INTERNAL_STEP_KK_3;

    return 0;
}

/* The payload is the key ID and the ephemeral key of the Initiator. */
static bool
hydro_internal_kx_kk_open(hydro_session *hs, uint8_t payload[HYDRO_INTERNAL_KK_PAYLOADBYTES],
                          const uint8_t packet1[HYDRO_KX_KK_PACKET1BYTES],
                          const char    ctx[HYDRO_CONTEXTBYTES],
                          const hydro_kx_keypair *kps, size_t count)
{
    return hydro_internal_kx_respond_keyring(hs, payload, HYDRO_INTERNAL_KK_PAYLOADBYTES, packet1,
                                             HYDRO_INTERNAL_PATTERN_KK, ctx, NULL, kps, count) &&
           hydro_internal_verdict(hydro_internal_mlkem_ek_ok(&payload[HYDRO_INTERNAL_KEYIDBYTES]));
}

static void
hydro_internal_kx_kk_reply(hydro_session *hs, hydro_session_pending *pending,
                           uint8_t       packet2[HYDRO_KX_KK_PACKET2BYTES],
                           const uint8_t e_ek[HYDRO_INTERNAL_EKBYTES],
                           const uint8_t peer_pk[HYDRO_KX_PUBLICKEYBYTES], uint8_t peer_found,
                           size_t peer_index)
{
    uint8_t digest[32];

    hydro_internal_mlkem_h(digest, peer_pk, HYDRO_KX_PUBLICKEYBYTES);
    hydro_session_absorb(hs, digest, sizeof digest);
    hydro_internal_kx_encaps_ephemeral(hs, packet2, e_ek);
    hydro_internal_kx_encaps_static(hs, &packet2[HYDRO_INTERNAL_CTBYTES], peer_pk);
    hydro_internal_kx_tag(hs, &packet2[2 * HYDRO_INTERNAL_CTBYTES]);
    hydro_internal_pending_setup(pending, hs, HYDRO_ROLE_RESPONDER, peer_found, peer_index);
    hydro_session_wipe(hs);
}

int
hydro_kx_kk_2(hydro_session_pending *pending, uint8_t packet2[HYDRO_KX_KK_PACKET2BYTES],
              const uint8_t *packet1, size_t packet1_len, const char ctx[HYDRO_CONTEXTBYTES],
              const uint8_t           peer_static_pk[HYDRO_KX_PUBLICKEYBYTES],
              const hydro_kx_keypair *static_kp)
{
    hydro_session  hs;
    const uint8_t *in;
    uint8_t        payload[HYDRO_INTERNAL_KK_PAYLOADBYTES];

    if (pending == NULL || packet2 == NULL || packet1 == NULL || ctx == NULL ||
        peer_static_pk == NULL || static_kp == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (packet1_len != HYDRO_KX_KK_PACKET1BYTES) {
        return -1;
    }
    in = hydro_internal_in(packet1, HYDRO_KX_KK_PACKET1BYTES);
    if (!hydro_internal_kx_pk_ok(peer_static_pk) ||
        !hydro_internal_kx_kk_open(&hs, payload, in, ctx, static_kp, 1) ||
        !hydro_internal_verdict(
            hydro_internal_ct_equal(payload, &peer_static_pk[1], HYDRO_INTERNAL_KEYIDBYTES))) {
        hydro_session_wipe(&hs);
        hydro_session_pending_wipe(pending);
        hydro_internal_wipe(packet2, HYDRO_KX_KK_PACKET2BYTES);
        return -1;
    }
    hydro_internal_kx_kk_reply(&hs, pending, packet2, &payload[HYDRO_INTERNAL_KEYIDBYTES],
                               peer_static_pk, 1, 0);

    return 0;
}

/*
 * Unknown clients get the same kind of reply, for a public key that nobody has the secret key of.
 * This doesn't leak which client it is, or if it was found.
 */
static HYDRO_INTERNAL_NOINLINE void
hydro_internal_kx_kk_find_and_reply(hydro_session *hs, hydro_session_pending *pending,
                                    uint8_t       packet2[HYDRO_KX_KK_PACKET2BYTES],
                                    const uint8_t payload[HYDRO_INTERNAL_KK_PAYLOADBYTES],
                                    const uint8_t *__counted_by(count * HYDRO_KX_PUBLICKEYBYTES)
                                        pks,
                                    size_t count)
{
    const uint32_t      zero = hydro_internal_optblocker;
    const uint32_t      id   = hydro_internal_load32_le(payload);
    uint8_t             peer_pk[HYDRO_KX_PUBLICKEYBYTES];
    hydro_kx_secret_key unused_sk;
    uint8_t            *candidate = packet2; /* To save stack space */
    const uint8_t      *entry;
    uint32_t            found = 0U;
    uint32_t            matches;
    uint32_t            mask;
    size_t              found_at = 0;
    size_t              i;

    hydro_internal_kx_ephemeral(&unused_sk, &peer_pk[HYDRO_HEADERBYTES]);
    hydro_internal_wipe(unused_sk.bytes, sizeof unused_sk.bytes);
    hydro_internal_header_set(peer_pk, id);
    hydro_internal_memcpy(candidate, peer_pk, HYDRO_KX_PUBLICKEYBYTES);
    for (i = 0; i < count; i++) {
        entry   = &pks[i * HYDRO_KX_PUBLICKEYBYTES];
        matches = hydro_internal_ct_equal(entry, peer_pk, HYDRO_HEADERBYTES) & (found ^ 1U);
        mask    = hydro_internal_ct_nonzero_mask(matches, zero);
        hydro_internal_ct_copy(candidate, entry, HYDRO_KX_PUBLICKEYBYTES, mask);
        found_at |= i & ((size_t) 0U - (size_t) (mask & 1U));
        found |= matches;
    }
    /* 0 is for anonymous clients. */
    found &= hydro_internal_ct_nonzero_mask(id, zero) &
             hydro_internal_mlkem_ek_ok(&candidate[HYDRO_HEADERBYTES]);
    mask = hydro_internal_ct_nonzero_mask(found, zero);
    hydro_internal_ct_copy(peer_pk, candidate, HYDRO_KX_PUBLICKEYBYTES, mask);
    found_at &= (size_t) 0U - (size_t) (mask & 1U);
    hydro_internal_kx_kk_reply(hs, pending, packet2, &payload[HYDRO_INTERNAL_KEYIDBYTES], peer_pk,
                               (uint8_t) found, found_at);
}

int
hydro_kx_kk_2_keyring(hydro_session_pending *pending, uint8_t packet2[HYDRO_KX_KK_PACKET2BYTES],
                      const uint8_t *packet1, size_t packet1_len,
                      const char ctx[HYDRO_CONTEXTBYTES], const uint8_t *peer_pks,
                      size_t peer_pk_count, const hydro_kx_keypair *static_kps,
                      size_t static_kp_count)
{
    hydro_session  hs;
    const uint8_t *in;
    uint8_t        payload[HYDRO_INTERNAL_KK_PAYLOADBYTES];

    if (pending == NULL || packet2 == NULL || packet1 == NULL || ctx == NULL || peer_pks == NULL ||
        static_kps == NULL || !hydro_internal_count_ok(peer_pk_count, HYDRO_KX_PUBLICKEYBYTES) ||
        !hydro_internal_count_ok(static_kp_count, sizeof *static_kps)) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (packet1_len != HYDRO_KX_KK_PACKET1BYTES) {
        return -1;
    }
    in = hydro_internal_in(packet1, HYDRO_KX_KK_PACKET1BYTES);
    if (!hydro_internal_kx_kk_open(&hs, payload, in, ctx,
                                   static_kps, static_kp_count)) {
        hydro_session_wipe(&hs);
        hydro_session_pending_wipe(pending);
        hydro_internal_wipe(packet2, HYDRO_KX_KK_PACKET2BYTES);
        return -1;
    }
    hydro_internal_kx_kk_find_and_reply(
        &hs, pending, packet2, payload,
        hydro_internal_in(peer_pks, peer_pk_count * HYDRO_KX_PUBLICKEYBYTES), peer_pk_count);

    return 0;
}

int
hydro_kx_kk_3(hydro_kx_state *state, hydro_session_pair *pair, const uint8_t *packet2,
              size_t packet2_len, const hydro_kx_keypair *static_kp)
{
    hydro_session  hs;
    const uint8_t *in;

    if (state == NULL || pair == NULL || packet2 == NULL || static_kp == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (packet2_len != HYDRO_KX_KK_PACKET2BYTES) {
        return -1;
    }
    if (state->step != HYDRO_INTERNAL_STEP_KK_3) {
        return HYDRO_INTERNAL_MISUSE(BAD_STATE);
    }
    if (!hydro_internal_kx_keypair_ok(static_kp)) {
        hydro_session_pair_wipe(pair);
        return -1;
    }
    in = hydro_internal_in(packet2, HYDRO_KX_KK_PACKET2BYTES);
    hs = state->hs;
    hydro_internal_kx_decaps_ephemeral(&hs, in, &state->eph_sk);
    hydro_internal_kx_decaps_static(&hs, &in[HYDRO_INTERNAL_CTBYTES], static_kp);
    if (hydro_internal_kx_finish(&hs, pair, &in[2 * HYDRO_INTERNAL_CTBYTES]) != 0) {
        return -1;
    }
    hydro_kx_state_wipe(state);

    return 0;
}

static void
hydro_internal_kx_psk_header(uint8_t        header[HYDRO_HEADERBYTES],
                            const uint8_t *_Nullable __counted_by_or_null(HYDRO_KEYBYTES) psk)
{
    if (psk != NULL) {
        hydro_internal_memcpy(header, psk, HYDRO_HEADERBYTES);
    } else {
        hydro_internal_header_set(header, HYDRO_KEY_ID_ANONYMOUS);
    }
}

/* The first packet of XX and NN has the same layout: a header, an ephemeral key and a tag. */
static void
hydro_internal_kx_e_start(hydro_session *hs, uint8_t pattern, const char ctx[HYDRO_CONTEXTBYTES],
                          const uint8_t *_Nullable __counted_by_or_null(HYDRO_KEYBYTES) psk,
                          const uint8_t packet1[HYDRO_KX_XX_PACKET1BYTES])
{
    hydro_internal_kx_start(hs, pattern, ctx);
    hydro_session_absorb(hs, packet1, HYDRO_HEADERBYTES);
    hydro_internal_kx_mix_psk(hs, psk);
    hydro_session_absorb(hs, &packet1[HYDRO_HEADERBYTES], HYDRO_INTERNAL_EKBYTES);
}

static void
hydro_internal_kx_e_send(hydro_kx_state *state, uint8_t packet1[HYDRO_KX_XX_PACKET1BYTES],
                         uint8_t pattern, const char ctx[HYDRO_CONTEXTBYTES],
                         const uint8_t *_Nullable __counted_by_or_null(HYDRO_KEYBYTES) psk)
{
    hydro_internal_kx_psk_header(packet1, psk);
    hydro_internal_kx_ephemeral(&state->eph_sk, &packet1[HYDRO_HEADERBYTES]);
    hydro_internal_kx_e_start(&state->hs, pattern, ctx, psk, packet1);
    hydro_internal_kx_tag(&state->hs, &packet1[HYDRO_HEADERBYTES + HYDRO_INTERNAL_EKBYTES]);
}

static bool
hydro_internal_kx_e_receive(hydro_session *hs, const uint8_t packet1[HYDRO_KX_XX_PACKET1BYTES],
                            uint8_t pattern, const char ctx[HYDRO_CONTEXTBYTES],
                            const uint8_t *_Nullable __counted_by_or_null(HYDRO_KEYBYTES) psk)
{
    uint8_t header[HYDRO_HEADERBYTES];

    hydro_internal_kx_psk_header(header, psk);
    if (!hydro_internal_header_match(packet1, header) ||
        !hydro_internal_verdict(hydro_internal_mlkem_ek_ok(&packet1[HYDRO_HEADERBYTES]))) {
        return false;
    }
    hydro_internal_kx_e_start(hs, pattern, ctx, psk, packet1);

    return hydro_internal_kx_tag_ok(hs, &packet1[HYDRO_HEADERBYTES + HYDRO_INTERNAL_EKBYTES]);
}

int
hydro_kx_xx_1(hydro_kx_state *state, uint8_t packet1[HYDRO_KX_XX_PACKET1BYTES],
              const char ctx[HYDRO_CONTEXTBYTES], const uint8_t psk[HYDRO_KEYBYTES])
{
    if (state == NULL || packet1 == NULL || ctx == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    hydro_kx_state_wipe(state);
    if (psk != NULL && psk[0] != HYDRO_SUITE_ID) {
        hydro_internal_wipe(packet1, HYDRO_KX_XX_PACKET1BYTES);
        return -1;
    }
    hydro_internal_kx_e_send(state, packet1, HYDRO_INTERNAL_PATTERN_XX, ctx, psk);
    state->step = HYDRO_INTERNAL_STEP_XX_3A;

    return 0;
}

int
hydro_kx_xx_2(hydro_kx_state *state, uint8_t packet2[HYDRO_KX_XX_PACKET2BYTES],
              const uint8_t *packet1, size_t packet1_len, const char ctx[HYDRO_CONTEXTBYTES],
              const uint8_t psk[HYDRO_KEYBYTES], const hydro_kx_keypair *static_kp)
{
    const uint8_t *in;
    uint8_t       *payload;

    if (state == NULL || packet2 == NULL || packet1 == NULL || ctx == NULL || static_kp == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (packet1_len != HYDRO_KX_XX_PACKET1BYTES) {
        return -1;
    }
    in      = hydro_internal_in(packet1, HYDRO_KX_XX_PACKET1BYTES);
    payload = &packet2[HYDRO_INTERNAL_CTBYTES];
    hydro_kx_state_wipe(state);
    if (!hydro_internal_kx_keypair_ok(static_kp) ||
        !hydro_internal_kx_e_receive(&state->hs, in, HYDRO_INTERNAL_PATTERN_XX, ctx, psk)) {
        hydro_kx_state_wipe(state);
        hydro_internal_wipe(packet2, HYDRO_KX_XX_PACKET2BYTES);
        return -1;
    }
    hydro_internal_kx_encaps_ephemeral(&state->hs, packet2, &in[HYDRO_HEADERBYTES]);
    hydro_internal_memcpy(payload, static_kp->pk, HYDRO_KX_PUBLICKEYBYTES);
    hydro_internal_kx_encrypt(&state->hs, payload, HYDRO_KX_PUBLICKEYBYTES);
    state->step = HYDRO_INTERNAL_STEP_XX_4;

    return 0;
}

int
hydro_kx_xx_3a(hydro_kx_state *state, uint8_t peer_pk_out[HYDRO_KX_PUBLICKEYBYTES],
               const uint8_t *packet2, size_t packet2_len)
{
    hydro_session  hs;
    const uint8_t *in;

    if (state == NULL || peer_pk_out == NULL || packet2 == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (packet2_len != HYDRO_KX_XX_PACKET2BYTES) {
        return -1;
    }
    if (state->step != HYDRO_INTERNAL_STEP_XX_3A) {
        return HYDRO_INTERNAL_MISUSE(BAD_STATE);
    }
    in = hydro_internal_in(packet2, HYDRO_KX_XX_PACKET2BYTES);
    hs = state->hs;
    hydro_internal_kx_decaps_ephemeral(&hs, in, &state->eph_sk);
    if (hydro_session_decrypt(&hs, peer_pk_out, HYDRO_KX_PUBLICKEYBYTES,
                              &in[HYDRO_INTERNAL_CTBYTES],
                              HYDRO_KX_PUBLICKEYBYTES + HYDRO_TAGBYTES, NULL, 0) != 0 ||
        !hydro_internal_kx_pk_ok(peer_pk_out)) {
        hydro_session_wipe(&hs);
        hydro_internal_wipe(peer_pk_out, HYDRO_KX_PUBLICKEYBYTES);
        return -1;
    }
    state->hs = hs;
    hydro_session_wipe(&hs);
    hydro_internal_wipe(state->eph_sk.bytes, sizeof state->eph_sk.bytes);
    hydro_internal_mlkem_h(state->peer_pk_hash, peer_pk_out, HYDRO_KX_PUBLICKEYBYTES);
    state->step = HYDRO_INTERNAL_STEP_XX_3B;

    return 0;
}

int
hydro_kx_xx_3b(hydro_kx_state *state, uint8_t packet3[HYDRO_KX_XX_PACKET3BYTES],
               const uint8_t peer_pk[HYDRO_KX_PUBLICKEYBYTES], const hydro_kx_keypair *static_kp)
{
    uint8_t *payload;
    uint8_t  digest[32];

    if (state == NULL || packet3 == NULL || peer_pk == NULL || static_kp == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (state->step != HYDRO_INTERNAL_STEP_XX_3B) {
        return HYDRO_INTERNAL_MISUSE(BAD_STATE);
    }
    /* This has to be the key that the previous step returned. */
    hydro_internal_mlkem_h(digest, peer_pk, HYDRO_KX_PUBLICKEYBYTES);
    if (!hydro_internal_verdict(
            hydro_internal_ct_equal(digest, state->peer_pk_hash, sizeof digest)) ||
        !hydro_internal_kx_keypair_ok(static_kp)) {
        hydro_kx_state_wipe(state);
        hydro_internal_wipe(packet3, HYDRO_KX_XX_PACKET3BYTES);
        return -1;
    }
    payload = &packet3[HYDRO_INTERNAL_CTBYTES];
    hydro_internal_kx_encaps_to(&state->hs, packet3, digest, &peer_pk[HYDRO_HEADERBYTES]);
    hydro_internal_memcpy(payload, static_kp->pk, HYDRO_KX_PUBLICKEYBYTES);
    hydro_internal_kx_encrypt(&state->hs, payload, HYDRO_KX_PUBLICKEYBYTES);
    state->step = HYDRO_INTERNAL_STEP_XX_5;

    return 0;
}

int
hydro_kx_xx_4(hydro_kx_state *state, hydro_session_pending *pending,
              uint8_t packet4[HYDRO_KX_XX_PACKET4BYTES],
              uint8_t peer_pk_out[HYDRO_KX_PUBLICKEYBYTES], const uint8_t *packet3,
              size_t packet3_len, const hydro_kx_keypair *static_kp)
{
    const uint8_t *in;
    bool           ok = false;

    if (state == NULL || pending == NULL || packet4 == NULL || peer_pk_out == NULL ||
        packet3 == NULL || static_kp == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (packet3_len != HYDRO_KX_XX_PACKET3BYTES) {
        return -1;
    }
    if (state->step != HYDRO_INTERNAL_STEP_XX_4) {
        return HYDRO_INTERNAL_MISUSE(BAD_STATE);
    }
    in = hydro_internal_in(packet3, HYDRO_KX_XX_PACKET3BYTES);
    if (hydro_internal_kx_keypair_ok(static_kp)) {
        hydro_internal_kx_decaps_static(&state->hs, in, static_kp);
        ok = hydro_session_decrypt(&state->hs, peer_pk_out, HYDRO_KX_PUBLICKEYBYTES,
                                   &in[HYDRO_INTERNAL_CTBYTES],
                                   HYDRO_KX_PUBLICKEYBYTES + HYDRO_TAGBYTES, NULL,
                                   0) == 0 &&
             hydro_internal_kx_pk_ok(peer_pk_out);
    }
    if (!ok) {
        hydro_kx_state_wipe(state);
        hydro_session_pending_wipe(pending);
        hydro_internal_wipe(packet4, HYDRO_KX_XX_PACKET4BYTES);
        hydro_internal_wipe(peer_pk_out, HYDRO_KX_PUBLICKEYBYTES);
        return -1;
    }
    hydro_internal_kx_encaps_static(&state->hs, packet4, peer_pk_out);
    hydro_internal_kx_tag(&state->hs, &packet4[HYDRO_INTERNAL_CTBYTES]);
    hydro_internal_pending_setup(pending, &state->hs, HYDRO_ROLE_RESPONDER, 1, SIZE_MAX);
    hydro_kx_state_wipe(state);

    return 0;
}

int
hydro_kx_xx_5(hydro_kx_state *state, hydro_session_pair *pair, const uint8_t *packet4,
              size_t packet4_len, const hydro_kx_keypair *static_kp)
{
    const uint8_t *in;
    int            ret = -1;

    if (state == NULL || pair == NULL || packet4 == NULL || static_kp == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (packet4_len != HYDRO_KX_XX_PACKET4BYTES) {
        return -1;
    }
    if (state->step != HYDRO_INTERNAL_STEP_XX_5) {
        return HYDRO_INTERNAL_MISUSE(BAD_STATE);
    }
    in = hydro_internal_in(packet4, HYDRO_KX_XX_PACKET4BYTES);
    if (hydro_internal_kx_keypair_ok(static_kp)) {
        hydro_internal_kx_decaps_static(&state->hs, in, static_kp);
        ret = hydro_internal_kx_finish(&state->hs, pair, &in[HYDRO_INTERNAL_CTBYTES]);
    } else {
        hydro_session_pair_wipe(pair);
    }
    hydro_kx_state_wipe(state);

    return ret;
}

int
hydro_kx_nn_1(hydro_kx_state *state, uint8_t packet1[HYDRO_KX_NN_PACKET1BYTES],
              const char ctx[HYDRO_CONTEXTBYTES], const uint8_t psk[HYDRO_KEYBYTES])
{
    if (state == NULL || packet1 == NULL || ctx == NULL || psk == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    hydro_kx_state_wipe(state);
    if (psk[0] != HYDRO_SUITE_ID) {
        hydro_internal_wipe(packet1, HYDRO_KX_NN_PACKET1BYTES);
        return -1;
    }
    hydro_internal_kx_e_send(state, packet1, HYDRO_INTERNAL_PATTERN_NN, ctx, psk);
    state->step = HYDRO_INTERNAL_STEP_NN_3;

    return 0;
}

int
hydro_kx_nn_2(hydro_session_pending *pending, uint8_t packet2[HYDRO_KX_NN_PACKET2BYTES],
              const uint8_t *packet1, size_t packet1_len, const char ctx[HYDRO_CONTEXTBYTES],
              const uint8_t psk[HYDRO_KEYBYTES])
{
    hydro_session  hs;
    const uint8_t *in;

    if (pending == NULL || packet2 == NULL || packet1 == NULL || ctx == NULL || psk == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (packet1_len != HYDRO_KX_NN_PACKET1BYTES) {
        return -1;
    }
    in = hydro_internal_in(packet1, HYDRO_KX_NN_PACKET1BYTES);
    if (!hydro_internal_kx_e_receive(&hs, in, HYDRO_INTERNAL_PATTERN_NN, ctx, psk)) {
        hydro_session_wipe(&hs);
        hydro_session_pending_wipe(pending);
        hydro_internal_wipe(packet2, HYDRO_KX_NN_PACKET2BYTES);
        return -1;
    }
    hydro_internal_kx_nk_reply(&hs, pending, packet2, &in[HYDRO_HEADERBYTES]);

    return 0;
}

int
hydro_kx_nn_3(hydro_kx_state *state, hydro_session_pair *pair, const uint8_t *packet2,
              size_t packet2_len)
{
    return hydro_internal_kx_nk_3(state, pair, packet2, packet2_len, HYDRO_INTERNAL_STEP_NN_3);
}

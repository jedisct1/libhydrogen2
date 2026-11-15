/*
 * Both sides absorb the same things in `hs`.
 * It gets a new key every time a pre-shared key or a KEM secret is added.
 */

#define HYDRO_INTERNAL_PATTERN_N  0x01
#define HYDRO_INTERNAL_PATTERN_KK 0x03

#define HYDRO_INTERNAL_CTBYTES         HYDRO_INTERNAL_MLKEM_CTBYTES
#define HYDRO_INTERNAL_EKBYTES         HYDRO_INTERNAL_MLKEM_EKBYTES
#define HYDRO_INTERNAL_SSBYTES         HYDRO_INTERNAL_MLKEM_SSBYTES

HYDRO_INTERNAL_STATIC_ASSERT(kx_n_packet1,
                             HYDRO_KX_N_PACKET1BYTES == HYDRO_KEM_PACKETBYTES + HYDRO_TAGBYTES);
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
hydro_internal_kx_mix_psk(hydro_session *hs, const uint8_t *psk)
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

static void
hydro_internal_kx_tag(hydro_session *hs, uint8_t tag[HYDRO_TAGBYTES])
{
    hydro_session_absorb(hs, hydro_internal_in(NULL, 0), 0);
    hydro_internal_extract(tag, HYDRO_TAGBYTES, hs->st, 0);
}

/* For the patterns where the Initiator already knows the key of the Responder. */
static void
hydro_internal_kx_start_to(hydro_session *hs, uint8_t pattern, const char ctx[HYDRO_CONTEXTBYTES],
                           const uint8_t *psk, const uint8_t pk[HYDRO_KX_PUBLICKEYBYTES])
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
                           uint8_t pattern, const char ctx[HYDRO_CONTEXTBYTES], const uint8_t *psk,
                           const uint8_t peer_pk[HYDRO_KX_PUBLICKEYBYTES])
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
hydro_internal_kx_respond_keyring(hydro_session *hs, uint8_t *out, size_t len,
                                  const uint8_t *packet1, uint8_t pattern,
                                  const char ctx[HYDRO_CONTEXTBYTES], const uint8_t *psk,
                                  const hydro_kx_keypair *kps, size_t count)
{
    size_t i;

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

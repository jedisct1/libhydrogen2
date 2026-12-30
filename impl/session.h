#define HYDRO_INTERNAL_MODE_DETERMINISTIC  0x01
#define HYDRO_INTERNAL_MODE_KEY_ONLY       0x02
#define HYDRO_INTERNAL_MODE_AUTO_NONCE     0x03
#define HYDRO_INTERNAL_MODE_EXPLICIT_NONCE 0x04
#define HYDRO_INTERNAL_MODE_SPLIT_I2R      0x05
#define HYDRO_INTERNAL_MODE_SPLIT_R2I      0x06
#define HYDRO_INTERNAL_MODE_KEM            0x07
#define HYDRO_INTERNAL_MODE_KX             0x08
#define HYDRO_INTERNAL_MODE_SECRETBOX      0x09
#define HYDRO_INTERNAL_MODE_HASH_UNKEYED   0x0a
#define HYDRO_INTERNAL_MODE_HASH_KEYED     0x0b
#define HYDRO_INTERNAL_MODE_KDF            0x0c

#define HYDRO_INTERNAL_INITBYTES       (HYDRO_HEADERBYTES + 1 + HYDRO_CONTEXTBYTES)
#define HYDRO_INTERNAL_INIT_NONCEBYTES (HYDRO_INTERNAL_INITBYTES + HYDRO_SESSION_NONCEBYTES)

static void
hydro_internal_init_block(uint8_t       block[HYDRO_INTERNAL_INITBYTES],
                          const uint8_t header[HYDRO_HEADERBYTES], uint8_t mode,
                          const char ctx[HYDRO_CONTEXTBYTES])
{
    hydro_internal_memcpy(block, header, HYDRO_HEADERBYTES);
    block[HYDRO_HEADERBYTES] = mode;
    hydro_internal_copy_label(&block[HYDRO_HEADERBYTES + 1], ctx);
}

static void
hydro_internal_unkeyed_setup(uint64_t st[25], uint8_t mode, const char ctx[HYDRO_CONTEXTBYTES])
{
    uint8_t block[1 + 1 + HYDRO_CONTEXTBYTES];

    block[0] = HYDRO_SUITE_ID;
    block[1] = mode;
    hydro_internal_copy_label(&block[2], ctx);
    hydro_internal_duplex_setup(st, hydro_internal_in(NULL, 0), 0, block, sizeof block,
                                HYDRO_INTERNAL_TRAILER_INIT);
}

static void
hydro_internal_keyed_setup(uint64_t st[25], const uint8_t key[HYDRO_KEYBYTES], uint8_t mode,
                           const char ctx[HYDRO_CONTEXTBYTES])
{
    uint8_t block[HYDRO_INTERNAL_INITBYTES];

    hydro_internal_init_block(block, key, mode, ctx);
    hydro_internal_duplex_setup(st, &key[HYDRO_HEADERBYTES], HYDRO_KEYBYTES - HYDRO_HEADERBYTES,
                                block, sizeof block, HYDRO_INTERNAL_TRAILER_INIT);
}

static void
hydro_internal_nonce_setup(uint64_t st[25], const uint8_t key[HYDRO_KEYBYTES], uint8_t mode,
                           const char    ctx[HYDRO_CONTEXTBYTES],
                           const uint8_t nonce[HYDRO_SESSION_NONCEBYTES])
{
    uint8_t block[HYDRO_INTERNAL_INIT_NONCEBYTES];

    hydro_internal_init_block(block, key, mode, ctx);
    hydro_internal_memcpy(&block[HYDRO_INTERNAL_INITBYTES], nonce, HYDRO_SESSION_NONCEBYTES);
    hydro_internal_duplex_setup(st, &key[HYDRO_HEADERBYTES], HYDRO_KEYBYTES - HYDRO_HEADERBYTES,
                                block, sizeof block, HYDRO_INTERNAL_TRAILER_INIT);
}

/* `inner` is the end of the state before the message was absorbed. */
static void
hydro_internal_bo_xor(const uint64_t inner[HYDRO_INTERNAL_INNERLANES],
                      const uint8_t  tag[HYDRO_TAGBYTES], uint8_t *__counted_by(len) buf,
                      size_t len)
{
    uint64_t st[25];

    hydro_internal_copy_lanes(&st[16], inner, HYDRO_INTERNAL_INNERLANES);
    hydro_internal_absorb_chunk(st, tag, HYDRO_TAGBYTES, HYDRO_INTERNAL_TRAILER_TAG);
    hydro_internal_deck_xor_final(st, buf, len);
}

/* The right tag is never copied, so there is nothing to wipe. */
static uint32_t
hydro_internal_tag_ok(const uint64_t st[25], const uint8_t tag[HYDRO_TAGBYTES])
{
    uint64_t diff = 0;
    uint32_t ok;
    size_t   i;

    for (i = 0; i < HYDRO_TAGBYTES / 8; i++) {
        diff |= st[i] ^ hydro_internal_load64_le(&tag[8 * i]);
    }
    ok = ~hydro_internal_ct_nonzero_mask((uint32_t) (diff | diff >> 32), hydro_internal_optblocker);
    ok &= 1U;

    HYDRO_INTERNAL_PUBLIC(&ok, sizeof ok);

    return ok;
}

/*
 * Deck-BO: the tag comes from the message, and the keystream comes from the tag.
 * Both functions work in place, and `st` is then ready for the next message.
 */
static void
hydro_internal_bo_encrypt(uint64_t st[25], uint8_t *__counted_by(len) buf, size_t len,
                          const uint8_t *__counted_by(adlen) ad, size_t adlen,
                          uint8_t tag[HYDRO_TAGBYTES])
{
    uint64_t inner[HYDRO_INTERNAL_INNERLANES];

    if (len == 0) {
        hydro_internal_deck_absorb(st, ad, adlen, HYDRO_INTERNAL_TRAILER_AD_ONLY);
        hydro_internal_extract(tag, HYDRO_TAGBYTES, st, 0);
        return;
    }
    if (adlen > 0) {
        hydro_internal_deck_absorb(st, ad, adlen, HYDRO_INTERNAL_TRAILER_AD);
    }
    hydro_internal_copy_lanes(inner, &st[16], HYDRO_INTERNAL_INNERLANES);
    hydro_internal_deck_absorb(st, buf, len, HYDRO_INTERNAL_TRAILER_MESSAGE);
    hydro_internal_extract(tag, HYDRO_TAGBYTES, st, 0);
    hydro_internal_bo_xor(inner, tag, buf, len);
    hydro_internal_wipe_lanes(inner, HYDRO_INTERNAL_INNERLANES);
}

/* The buffer is decrypted even if the tag is wrong. */
static uint32_t
hydro_internal_bo_decrypt(uint64_t st[25], uint8_t *__counted_by(len) buf, size_t len,
                          const uint8_t *__counted_by(adlen) ad, size_t adlen,
                          const uint8_t tag[HYDRO_TAGBYTES])
{
    if (len == 0) {
        hydro_internal_deck_absorb(st, ad, adlen, HYDRO_INTERNAL_TRAILER_AD_ONLY);
    } else {
        if (adlen > 0) {
            hydro_internal_deck_absorb(st, ad, adlen, HYDRO_INTERNAL_TRAILER_AD);
        }
        hydro_internal_bo_xor(&st[16], tag, buf, len);
        hydro_internal_deck_absorb(st, buf, len, HYDRO_INTERNAL_TRAILER_MESSAGE);
    }
    return hydro_internal_tag_ok(st, tag);
}

static void
hydro_internal_seal(uint64_t st[25], uint8_t *c, const void *m, size_t mlen, const void *ad,
                    size_t adlen)
{
    uint8_t *out = hydro_internal_out(c, mlen + HYDRO_TAGBYTES);

    if ((const void *) c != m) {
        hydro_internal_memcpy(out, hydro_internal_in(m, mlen), mlen);
    }
    hydro_internal_bo_encrypt(st, out, mlen, hydro_internal_in(ad, adlen), adlen, &out[mlen]);
}

/*
 * Returns 1 if the tag is right and `allowed` is 1.
 * If not, it erases `m` and returns 0.
 */
static uint32_t
hydro_internal_open(uint64_t st[25], void *m, const uint8_t *c, size_t clen, const void *ad,
                    size_t adlen, uint32_t allowed)
{
    const size_t   mlen = clen - HYDRO_TAGBYTES;
    const uint8_t *in   = hydro_internal_in(c, clen);
    uint8_t       *out  = hydro_internal_out(m, mlen);
    uint8_t        tag[HYDRO_TAGBYTES];
    uint32_t       ok;

    hydro_internal_memcpy(tag, &in[mlen], sizeof tag);
    if (m != (const void *) c) {
        hydro_internal_memcpy(out, in, mlen);
    }
    ok = hydro_internal_bo_decrypt(st, out, mlen, hydro_internal_in(ad, adlen), adlen, tag);
    ok &= allowed;
    HYDRO_INTERNAL_PUBLIC(&ok, sizeof ok);
    if (ok == 0) {
        hydro_internal_memset(out, 0, mlen);
    }

    return ok;
}

/* After a message, the output starts with its tag, so that part is skipped. */
static void
hydro_internal_session_rewind(hydro_session *session, uint64_t squeeze_offset)
{
    hydro_internal_wipe_lanes(session->squeezer, 25);
    session->squeeze_offset = squeeze_offset;
    session->has_squeezer   = 0;
}

static void
hydro_internal_session_commit(hydro_session *session, const uint64_t st[25])
{
    hydro_internal_copy_lanes(session->st, st, 25);
    hydro_internal_session_rewind(session, HYDRO_TAGBYTES);
}

static void
hydro_internal_session_start(hydro_session *session, bool is_keyed)
{
    hydro_internal_session_rewind(session, 0);
    session->is_keyed    = is_keyed ? 1 : 0;
    session->initialized = 1;
    hydro_internal_memset(session->reserved, 0, sizeof session->reserved);
}

static void
hydro_internal_session_setup(hydro_session *session, const uint8_t *__counted_by(key_len) key,
                             size_t key_len, const uint8_t *__counted_by(block_len) block,
                             size_t block_len, bool is_keyed)
{
    hydro_internal_duplex_setup(session->st, key, key_len, block, block_len,
                                HYDRO_INTERNAL_TRAILER_INIT);
    hydro_internal_session_start(session, is_keyed);
}

static void
hydro_internal_at_setup(uint64_t st[25], const hydro_session *session, uint64_t msg_id)
{
    uint8_t msg_id_le[8];

    hydro_internal_store64_le(msg_id_le, msg_id);
    hydro_internal_copy_lanes(&st[16], &session->st[16], HYDRO_INTERNAL_INNERLANES);
    hydro_internal_absorb_chunk(st, msg_id_le, sizeof msg_id_le, HYDRO_INTERNAL_TRAILER_AT);
}

static inline bool
hydro_internal_session_keyed(const hydro_session *session)
{
    return session->initialized == 1 && session->is_keyed == 1;
}

void
hydro_session_wipe(hydro_session *session)
{
    if (session == NULL) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    HYDRO_INTERNAL_WIPE_OBJECT(session);
}

void
hydro_session_pair_wipe(hydro_session_pair *pair)
{
    if (pair == NULL) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    HYDRO_INTERNAL_WIPE_OBJECT(pair);
}

void
hydro_session_clone(hydro_session *dst, const hydro_session *src)
{
    if (dst == NULL || src == NULL) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    if (src->initialized != 1) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_STATE);
    }
    *dst = *src;
}

void
hydro_session_init_deterministic(hydro_session *session, const char ctx[HYDRO_CONTEXTBYTES])
{
    if (session == NULL || ctx == NULL) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    hydro_internal_unkeyed_setup(session->st, HYDRO_INTERNAL_MODE_DETERMINISTIC, ctx);
    hydro_internal_session_start(session, false);
}

int
hydro_session_init_key(hydro_session *session, const char ctx[HYDRO_CONTEXTBYTES],
                       const uint8_t key[HYDRO_KEYBYTES])
{
    if (session == NULL || ctx == NULL || key == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (key[0] != HYDRO_SUITE_ID) {
        hydro_session_wipe(session);
        return -1;
    }
    hydro_internal_keyed_setup(session->st, key, HYDRO_INTERNAL_MODE_KEY_ONLY, ctx);
    hydro_internal_session_start(session, true);

    return 0;
}

int
hydro_session_init(hydro_session *session, uint8_t header_out[HYDRO_SESSION_HEADERBYTES],
                   const char ctx[HYDRO_CONTEXTBYTES], const uint8_t key[HYDRO_KEYBYTES])
{
    uint8_t *nonce;

    if (session == NULL || header_out == NULL || ctx == NULL || key == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (key[0] != HYDRO_SUITE_ID) {
        hydro_session_wipe(session);
        hydro_internal_wipe(header_out, HYDRO_SESSION_HEADERBYTES);
        return -1;
    }
    nonce = &header_out[HYDRO_HEADERBYTES];
    hydro_internal_memcpy(header_out, key, HYDRO_HEADERBYTES);
    hydro_random_buf(nonce, HYDRO_SESSION_NONCEBYTES);
    hydro_internal_nonce_setup(session->st, key, HYDRO_INTERNAL_MODE_AUTO_NONCE, ctx, nonce);
    hydro_internal_session_start(session, true);

    return hydro_session_encrypt_detached(session, NULL, 0, &nonce[HYDRO_SESSION_NONCEBYTES], NULL,
                                          0);
}

int
hydro_session_open_keyring(hydro_session *session, const uint8_t *header_in, size_t header_in_len,
                           const char ctx[HYDRO_CONTEXTBYTES], const uint8_t *keys,
                           size_t key_count)
{
    const uint8_t *header;
    const uint8_t *nonce;
    const uint8_t *tag;
    const uint8_t *ring;
    size_t         i;

    if (session == NULL || header_in == NULL || ctx == NULL || keys == NULL ||
        !hydro_internal_count_ok(key_count, HYDRO_KEYBYTES)) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (header_in_len != HYDRO_SESSION_HEADERBYTES) {
        return -1;
    }
    header = hydro_internal_in(header_in, header_in_len);
    nonce  = &header[HYDRO_HEADERBYTES];
    tag    = &header[HYDRO_HEADERBYTES + HYDRO_SESSION_NONCEBYTES];
    ring   = hydro_internal_in(keys, key_count * HYDRO_KEYBYTES);
    for (i = 0; i < key_count; i++) {
        const uint8_t *key = &ring[i * HYDRO_KEYBYTES];

        if (!hydro_internal_header_match(header, key)) {
            continue;
        }
        hydro_internal_nonce_setup(session->st, key, HYDRO_INTERNAL_MODE_AUTO_NONCE, ctx, nonce);
        hydro_internal_session_start(session, true);
        if (hydro_session_decrypt_detached(session, NULL, 0, tag, NULL, 0) == 0) {
            return 0;
        }
    }
    hydro_session_wipe(session);

    return -1;
}

int
hydro_session_open(hydro_session *session, const uint8_t *header_in, size_t header_in_len,
                   const char ctx[HYDRO_CONTEXTBYTES], const uint8_t key[HYDRO_KEYBYTES])
{
    return hydro_session_open_keyring(session, header_in, header_in_len, ctx, key, 1);
}

int
hydro_session_init_with_nonce(hydro_session *session, const char ctx[HYDRO_CONTEXTBYTES],
                              const uint8_t key[HYDRO_KEYBYTES], const void *nonce,
                              size_t nonce_len)
{
    if (session == NULL || ctx == NULL || key == NULL || (nonce == NULL && nonce_len > 0)) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (key[0] != HYDRO_SUITE_ID) {
        hydro_session_wipe(session);
        return -1;
    }
    hydro_internal_keyed_setup(session->st, key, HYDRO_INTERNAL_MODE_EXPLICIT_NONCE, ctx);
    hydro_internal_deck_absorb(session->st, hydro_internal_in(nonce, nonce_len), nonce_len,
                               HYDRO_INTERNAL_TRAILER_INIT);
    hydro_internal_session_start(session, true);

    return 0;
}

static int
hydro_internal_encrypt_check(const hydro_session *_Nullable session, const uint8_t *_Nullable c,
                             size_t c_maxlen, const void *_Nullable m, size_t mlen,
                             const void *_Nullable ad, size_t adlen)
{
    if (session == NULL || c == NULL || (m == NULL && mlen > 0) || (ad == NULL && adlen > 0)) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (c_maxlen < HYDRO_TAGBYTES || mlen > c_maxlen - HYDRO_TAGBYTES) {
        return HYDRO_INTERNAL_MISUSE(BAD_LENGTH);
    }
    return hydro_internal_session_keyed(session) ? 0 : HYDRO_INTERNAL_MISUSE(BAD_STATE);
}

static int
hydro_internal_decrypt_check(const hydro_session *_Nullable session, const void *_Nullable m,
                             size_t m_maxlen, const uint8_t *_Nullable c, size_t clen,
                             const void *_Nullable ad, size_t adlen)
{
    if (session == NULL || c == NULL || (m == NULL && m_maxlen > 0) || (ad == NULL && adlen > 0)) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (clen < HYDRO_TAGBYTES || clen - HYDRO_TAGBYTES > m_maxlen) {
        return -1;
    }
    return hydro_internal_session_keyed(session) ? 0 : HYDRO_INTERNAL_MISUSE(BAD_STATE);
}

static int
hydro_internal_detached_check(const hydro_session *_Nullable session, const void *_Nullable buf,
                              size_t buf_len, const uint8_t *_Nullable tag,
                              const void *_Nullable ad, size_t adlen)
{
    if (session == NULL || tag == NULL || (buf == NULL && buf_len > 0) ||
        (ad == NULL && adlen > 0)) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    return hydro_internal_session_keyed(session) ? 0 : HYDRO_INTERNAL_MISUSE(BAD_STATE);
}

int
hydro_session_encrypt(hydro_session *session, uint8_t *c, size_t c_maxlen, const void *m,
                      size_t mlen, const void *ad, size_t adlen)
{
    if (hydro_internal_encrypt_check(session, c, c_maxlen, m, mlen, ad, adlen) != 0) {
        return -1;
    }
    hydro_internal_seal(session->st, c, m, mlen, ad, adlen);
    hydro_internal_session_rewind(session, HYDRO_TAGBYTES);

    return 0;
}

int
hydro_session_encrypt_detached(hydro_session *session, void *buf, size_t buf_len,
                               uint8_t tag[HYDRO_TAGBYTES], const void *ad, size_t adlen)
{
    if (hydro_internal_detached_check(session, buf, buf_len, tag, ad, adlen) != 0) {
        return -1;
    }
    hydro_internal_bo_encrypt(session->st, hydro_internal_out(buf, buf_len), buf_len,
                              hydro_internal_in(ad, adlen), adlen, tag);
    hydro_internal_session_rewind(session, HYDRO_TAGBYTES);

    return 0;
}

int
hydro_session_decrypt(hydro_session *session, void *m, size_t m_maxlen, const uint8_t *c,
                      size_t clen, const void *ad, size_t adlen)
{
    uint64_t st[25];
    uint32_t ok;

    if (hydro_internal_decrypt_check(session, m, m_maxlen, c, clen, ad, adlen) != 0) {
        return -1;
    }
    hydro_internal_copy_lanes(st, session->st, 25);
    ok = hydro_internal_open(st, m, c, clen, ad, adlen, 1U);
    if (ok == 1U) {
        hydro_internal_session_commit(session, st);
    }
    hydro_internal_wipe_lanes(st, 25);

    return ok == 1U ? 0 : -1;
}

int
hydro_session_decrypt_detached(hydro_session *session, void *buf, size_t buf_len,
                               const uint8_t tag[HYDRO_TAGBYTES], const void *ad,
                               size_t adlen)
{
    uint8_t *out;
    uint64_t st[25];
    uint32_t ok;

    if (hydro_internal_detached_check(session, buf, buf_len, tag, ad, adlen) != 0) {
        return -1;
    }
    out = hydro_internal_out(buf, buf_len);
    hydro_internal_copy_lanes(st, session->st, 25);
    ok = hydro_internal_bo_decrypt(st, out, buf_len, hydro_internal_in(ad, adlen), adlen, tag);
    if (ok == 1U) {
        hydro_internal_session_commit(session, st);
    } else {
        hydro_internal_memset(out, 0, buf_len);
    }
    hydro_internal_wipe_lanes(st, 25);

    return ok == 1U ? 0 : -1;
}

int
hydro_session_encrypt_final(hydro_session *session, uint8_t *c, size_t c_maxlen, const void *m,
                            size_t mlen, const void *ad, size_t adlen)
{
    if (hydro_internal_encrypt_check(session, c, c_maxlen, m, mlen, ad, adlen) != 0) {
        return -1;
    }
    hydro_internal_absorb_chunk(session->st, hydro_internal_in(NULL, 0), 0,
                                HYDRO_INTERNAL_TRAILER_FINAL);

    return hydro_session_encrypt(session, c, c_maxlen, m, mlen, ad, adlen);
}

int
hydro_session_decrypt_final(hydro_session *session, void *m, size_t m_maxlen, const uint8_t *c,
                            size_t clen, const void *ad, size_t adlen)
{
    uint64_t st[25];
    uint32_t ok;

    if (hydro_internal_decrypt_check(session, m, m_maxlen, c, clen, ad, adlen) != 0) {
        return -1;
    }
    hydro_internal_copy_lanes(&st[16], &session->st[16], HYDRO_INTERNAL_INNERLANES);
    hydro_internal_absorb_chunk(st, hydro_internal_in(NULL, 0), 0, HYDRO_INTERNAL_TRAILER_FINAL);
    ok = hydro_internal_open(st, m, c, clen, ad, adlen, 1U);
    if (ok == 1U) {
        hydro_internal_session_commit(session, st);
    }
    hydro_internal_wipe_lanes(st, 25);

    return ok == 1U ? 0 : -1;
}

int
hydro_session_encrypt_at(const hydro_session *session, uint8_t *c, size_t c_maxlen, const void *m,
                         size_t mlen, uint64_t msg_id, const void *ad, size_t adlen)
{
    uint64_t st[25];

    if (hydro_internal_encrypt_check(session, c, c_maxlen, m, mlen, ad, adlen) != 0) {
        return -1;
    }
    hydro_internal_at_setup(st, session, msg_id);
    hydro_internal_seal(st, c, m, mlen, ad, adlen);
    hydro_internal_wipe_lanes(st, 25);

    return 0;
}

int
hydro_session_decrypt_at(const hydro_session *session, void *m, size_t m_maxlen, const uint8_t *c,
                         size_t clen, uint64_t msg_id, const void *ad, size_t adlen)
{
    uint64_t st[25];
    uint32_t ok;

    if (hydro_internal_decrypt_check(session, m, m_maxlen, c, clen, ad, adlen) != 0) {
        return -1;
    }
    hydro_internal_at_setup(st, session, msg_id);
    ok = hydro_internal_open(st, m, c, clen, ad, adlen, 1U);
    hydro_internal_wipe_lanes(st, 25);

    return ok == 1U ? 0 : -1;
}

int
hydro_session_encrypt_detached_at(const hydro_session *session, void *buf, size_t buf_len,
                                  uint8_t tag[HYDRO_TAGBYTES], uint64_t msg_id,
                                  const void *ad, size_t adlen)
{
    uint64_t st[25];

    if (hydro_internal_detached_check(session, buf, buf_len, tag, ad, adlen) != 0) {
        return -1;
    }
    hydro_internal_at_setup(st, session, msg_id);
    hydro_internal_bo_encrypt(st, hydro_internal_out(buf, buf_len), buf_len,
                              hydro_internal_in(ad, adlen), adlen, tag);
    hydro_internal_wipe_lanes(st, 25);

    return 0;
}

int
hydro_session_decrypt_detached_at(const hydro_session *session, void *buf, size_t buf_len,
                                  const uint8_t tag[HYDRO_TAGBYTES], uint64_t msg_id,
                                  const void *ad, size_t adlen)
{
    uint8_t *out;
    uint64_t st[25];
    uint32_t ok;

    if (hydro_internal_detached_check(session, buf, buf_len, tag, ad, adlen) != 0) {
        return -1;
    }
    out = hydro_internal_out(buf, buf_len);
    hydro_internal_at_setup(st, session, msg_id);
    ok = hydro_internal_bo_decrypt(st, out, buf_len, hydro_internal_in(ad, adlen), adlen, tag);
    if (ok != 1U) {
        hydro_internal_memset(out, 0, buf_len);
    }
    hydro_internal_wipe_lanes(st, 25);

    return ok == 1U ? 0 : -1;
}

void
hydro_session_absorb(hydro_session *session, const void *data, size_t data_len)
{
    if (session == NULL || (data == NULL && data_len > 0)) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    if (session->initialized != 1) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_STATE);
    }
    hydro_internal_deck_absorb(session->st, hydro_internal_in(data, data_len), data_len,
                               HYDRO_INTERNAL_TRAILER_AD_ONLY);
    hydro_internal_session_rewind(session, HYDRO_TAGBYTES);
}

int
hydro_session_squeeze(hydro_session *session, uint8_t *out, size_t out_len)
{
    uint64_t inner[HYDRO_INTERNAL_INNERLANES];
    uint8_t *buf;
    uint64_t index;
    size_t   skip;
    size_t   whole;
    size_t   n = 0;

    if (session == NULL || (out == NULL && out_len > 0)) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (session->initialized != 1) {
        return HYDRO_INTERNAL_MISUSE(BAD_STATE);
    }
    if (out_len > UINT64_MAX - session->squeeze_offset) {
        return HYDRO_INTERNAL_MISUSE(BAD_LENGTH);
    }
    if (out_len == 0) {
        return 0;
    }
    buf = hydro_internal_out(out, out_len);
    hydro_internal_memset(buf, 0, out_len);
    index = session->squeeze_offset / HYDRO_INTERNAL_BLOCKBYTES;
    skip  = (size_t) (session->squeeze_offset % HYDRO_INTERNAL_BLOCKBYTES);
    session->squeeze_offset += out_len;
    if (index == 0 || skip != 0) {
        n = HYDRO_INTERNAL_MIN(out_len, HYDRO_INTERNAL_BLOCKBYTES - skip);
        hydro_internal_xor_state(buf, n, index == 0 ? session->st : session->squeezer, skip);
        index++;
        if (n == out_len && session->squeeze_offset % HYDRO_INTERNAL_BLOCKBYTES != 0) {
            return 0;
        }
    }
    hydro_internal_counter_inner(inner, &session->st[16]);
    whole = (out_len - n) - (out_len - n) % HYDRO_INTERNAL_BLOCKBYTES;
    hydro_internal_xor_counter_blocks(&buf[n], whole, session->squeezer, inner, index);
    n += whole;
    if (n < out_len) {
        hydro_internal_counter_block(session->squeezer, inner,
                                     index + whole / HYDRO_INTERNAL_BLOCKBYTES);
        hydro_internal_xor_state(&buf[n], out_len - n, session->squeezer, 0);
        session->has_squeezer = 1;
    } else {
        hydro_internal_wipe_lanes(session->squeezer, 25);
        session->has_squeezer = 0;
    }
    hydro_internal_wipe_lanes(inner, HYDRO_INTERNAL_INNERLANES);

    return 0;
}

/*
 * Keccak can be inverted, so changing the state is not enough to protect old messages.
 * We start over from a derived key instead.
 */
void
hydro_session_ratchet(hydro_session *session)
{
    const uint8_t *nothing = hydro_internal_in(NULL, 0);
    uint8_t        k_next[32];
    bool           was_keyed;

    if (session == NULL) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    if (session->initialized != 1) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_STATE);
    }
    hydro_internal_absorb_chunk(session->st, nothing, 0, HYDRO_INTERNAL_TRAILER_RATCHET);
    hydro_internal_extract(k_next, sizeof k_next, session->st, 0);
    was_keyed = session->is_keyed == 1;
    hydro_internal_session_setup(session, k_next, sizeof k_next, nothing, 0, was_keyed);
    hydro_internal_wipe(k_next, sizeof k_next);
}

static void
hydro_internal_direction_setup(hydro_session *session, const uint8_t key[32], hydro_role sender)
{
    const uint8_t block[2] = { HYDRO_SUITE_ID, sender == HYDRO_ROLE_INITIATOR
                                                   ? HYDRO_INTERNAL_MODE_SPLIT_I2R
                                                   : HYDRO_INTERNAL_MODE_SPLIT_R2I };

    hydro_internal_session_setup(session, key, 32, block, sizeof block, true);
}

/* A later copy of `session` must not give the keys of the pair. */
static void
hydro_internal_split_session(hydro_session *session, hydro_session *rx, uint8_t tx_key[32],
                             uint8_t binding[HYDRO_SESSION_BINDINGBYTES], hydro_role role)
{
    uint8_t        material[HYDRO_SESSION_BINDINGBYTES + 3 * 32];
    const uint8_t *i2r     = &material[HYDRO_SESSION_BINDINGBYTES];
    const uint8_t *r2i     = &material[HYDRO_SESSION_BINDINGBYTES + 32];
    const uint8_t *next    = &material[HYDRO_SESSION_BINDINGBYTES + 64];
    const uint8_t *nothing = hydro_internal_in(NULL, 0);

    hydro_internal_absorb_chunk(session->st, nothing, 0, HYDRO_INTERNAL_TRAILER_SPLIT);
    hydro_internal_extract(material, sizeof material, session->st, 0);
    hydro_internal_session_setup(session, next, 32, nothing, 0, true);
    hydro_internal_memcpy(binding, material, HYDRO_SESSION_BINDINGBYTES);
    if (role == HYDRO_ROLE_INITIATOR) {
        hydro_internal_memcpy(tx_key, i2r, 32);
        hydro_internal_direction_setup(rx, r2i, HYDRO_ROLE_RESPONDER);
    } else {
        hydro_internal_memcpy(tx_key, r2i, 32);
        hydro_internal_direction_setup(rx, i2r, HYDRO_ROLE_INITIATOR);
    }
    hydro_internal_wipe(material, sizeof material);
}

static void
hydro_internal_split(hydro_session *session, hydro_session_pair *pair, hydro_role role)
{
    uint8_t tx_key[32];

    hydro_internal_split_session(session, &pair->rx, tx_key, pair->binding, role);
    hydro_internal_direction_setup(&pair->tx, tx_key, role);
    hydro_internal_wipe(tx_key, sizeof tx_key);
}

int
hydro_session_split(hydro_session *session, hydro_session_pair *pair, hydro_role role)
{
    if (session == NULL || pair == NULL ||
        (role != HYDRO_ROLE_INITIATOR && role != HYDRO_ROLE_RESPONDER)) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (!hydro_internal_session_keyed(session)) {
        return HYDRO_INTERNAL_MISUSE(BAD_STATE);
    }
    hydro_internal_split(session, pair, role);

    return 0;
}

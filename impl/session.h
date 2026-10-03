#define HYDRO_INTERNAL_MODE_DETERMINISTIC  0x01
#define HYDRO_INTERNAL_MODE_KEY_ONLY       0x02
#define HYDRO_INTERNAL_MODE_HASH_UNKEYED   0x0a
#define HYDRO_INTERNAL_MODE_HASH_KEYED     0x0b
#define HYDRO_INTERNAL_MODE_KDF            0x0c

#define HYDRO_INTERNAL_INITBYTES       (HYDRO_HEADERBYTES + 1 + HYDRO_CONTEXTBYTES)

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
hydro_internal_session_rewind(hydro_session *session, uint64_t squeeze_offset)
{
    hydro_internal_wipe_lanes(session->squeezer, 25);
    session->squeeze_offset = squeeze_offset;
    session->has_squeezer   = 0;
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
hydro_internal_session_setup(hydro_session *session, const uint8_t *key, size_t key_len,
                             const uint8_t *block, size_t block_len, bool is_keyed)
{
    hydro_internal_duplex_setup(session->st, key, key_len, block, block_len,
                                HYDRO_INTERNAL_TRAILER_INIT);
    hydro_internal_session_start(session, is_keyed);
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

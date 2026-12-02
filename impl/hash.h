/*
 * The last block of a chunk is absorbed differently, and we can't know that it's the last one before we get more data.
 * So the last block always waits in a buffer, and a chunk only ends when the next one starts.
 */

static int
hydro_internal_hash_setup(uint64_t st[25], const char ctx[HYDRO_CONTEXTBYTES],
                          const uint8_t *_Nullable __counted_by_or_null(HYDRO_KEYBYTES) key)
{
    if (key == NULL) {
        hydro_internal_unkeyed_setup(st, HYDRO_INTERNAL_MODE_HASH_UNKEYED, ctx);
        return 0;
    }
    if (key[0] != HYDRO_SUITE_ID) {
        return -1;
    }
    hydro_internal_keyed_setup(st, key, HYDRO_INTERNAL_MODE_HASH_KEYED, ctx);

    return 0;
}

static void
hydro_internal_hash_buffer(uint64_t st[25], uint8_t buf[HYDRO_INTERNAL_BLOCKBYTES],
                           uint8_t *buf_len, const uint8_t *__counted_by(len) in, size_t len)
{
    size_t pos = 0;
    size_t n;

    while (pos < len) {
        if (*buf_len == HYDRO_INTERNAL_BLOCKBYTES) {
            hydro_internal_duplex_absorb(st, buf, HYDRO_INTERNAL_BLOCKBYTES,
                                         HYDRO_INTERNAL_TRAILER_BLOCK);
            *buf_len = 0;
        }
        while (*buf_len == 0 && len - pos > HYDRO_INTERNAL_BLOCKBYTES) {
            hydro_internal_duplex_absorb(st, &in[pos], HYDRO_INTERNAL_BLOCKBYTES,
                                         HYDRO_INTERNAL_TRAILER_BLOCK);
            pos += HYDRO_INTERNAL_BLOCKBYTES;
        }
        n = HYDRO_INTERNAL_MIN(len - pos, (size_t) (HYDRO_INTERNAL_BLOCKBYTES - *buf_len));
        hydro_internal_memcpy(&buf[*buf_len], &in[pos], n);
        *buf_len = (uint8_t) (*buf_len + n);
        pos += n;
    }
}

static void
hydro_internal_hash_end_chunk(hydro_hash_state *state)
{
    uint8_t cv[HYDRO_INTERNAL_CVBYTES];

    hydro_internal_duplex_absorb(state->chunk_st, state->chunk_buf, state->chunk_buf_len,
                                 HYDRO_INTERNAL_TRAILER_CV);
    hydro_internal_extract(cv, sizeof cv, state->chunk_st, 0);
    hydro_internal_hash_buffer(state->root_st, state->root_buf, &state->root_buf_len, cv,
                               sizeof cv);
    hydro_internal_wipe(cv, sizeof cv);
}

/* Returns how many bytes were absorbed. */
static size_t
hydro_internal_hash_whole_chunks(hydro_hash_state *state, const uint8_t *__counted_by(len) in,
                                 size_t len)
{
    uint8_t  cvs[HYDRO_INTERNAL_MAX_WAYS * HYDRO_INTERNAL_CVBYTES];
    uint64_t inner[HYDRO_INTERNAL_INNERLANES];
    size_t   count;
    size_t   pos = 0;

    while (len - pos >= HYDRO_INTERNAL_CHUNKBYTES) {
        count = hydro_internal_absorb_some_chunks(
            inner, cvs, state->start_cv, &in[pos],
            (len - pos) - (len - pos) % HYDRO_INTERNAL_CHUNKBYTES, HYDRO_INTERNAL_TRAILER_CV);
        hydro_internal_hash_buffer(state->root_st, state->root_buf, &state->root_buf_len, cvs,
                                   count * HYDRO_INTERNAL_CVBYTES);
        pos += count * HYDRO_INTERNAL_CHUNKBYTES;
    }
    hydro_internal_wipe(cvs, sizeof cvs);
    hydro_internal_wipe_lanes(inner, HYDRO_INTERNAL_INNERLANES);

    return pos;
}

static void
hydro_internal_hash_absorb(hydro_hash_state *state, const uint8_t *__counted_by(len) in, size_t len)
{
    size_t pos = 0;
    size_t n;

    while (pos < len) {
        if (state->chunk_pos == HYDRO_INTERNAL_CHUNKBYTES) {
            if (state->multi_chunk == 0) {
                hydro_internal_duplex_absorb(state->root_st, state->root_buf,
                                             HYDRO_INTERNAL_BLOCKBYTES,
                                             HYDRO_INTERNAL_TRAILER_BLOCK);
                state->root_buf_len = 0;
                state->multi_chunk  = 1;
            } else {
                hydro_internal_hash_end_chunk(state);
            }
            /* Always leave one byte, because this may be the last chunk. */
            pos += hydro_internal_hash_whole_chunks(state, &in[pos], len - pos - 1);
            hydro_internal_copy_lanes(&state->chunk_st[16], state->start_cv,
                                      HYDRO_INTERNAL_INNERLANES);
            state->chunk_pos     = 0;
            state->chunk_buf_len = 0;
        }
        n = HYDRO_INTERNAL_MIN(len - pos, (size_t) (HYDRO_INTERNAL_CHUNKBYTES - state->chunk_pos));
        if (state->multi_chunk == 0) {
            hydro_internal_hash_buffer(state->root_st, state->root_buf, &state->root_buf_len,
                                       &in[pos], n);
        } else {
            hydro_internal_hash_buffer(state->chunk_st, state->chunk_buf, &state->chunk_buf_len,
                                       &in[pos], n);
        }
        state->chunk_pos = (uint16_t) (state->chunk_pos + n);
        pos += n;
    }
}

/* Also wipes `state`. */
static void
hydro_internal_hash_finish(hydro_hash_state *state, uint8_t *__counted_by(out_len) out,
                           size_t out_len)
{
    if (state->multi_chunk != 0) {
        hydro_internal_hash_end_chunk(state);
    }
    hydro_internal_duplex_absorb(state->root_st, state->root_buf, state->root_buf_len,
                                 HYDRO_INTERNAL_TRAILER_EMPTY);
    hydro_internal_deck_squeeze_final(state->root_st, out, out_len);
    HYDRO_INTERNAL_WIPE_OBJECT(state);
}

/* `root_st` must already contain everything that comes before the message. */
static void
hydro_internal_hash_start(hydro_hash_state *state)
{
    hydro_internal_copy_lanes(state->start_cv, &state->root_st[16], HYDRO_INTERNAL_INNERLANES);
    state->initialized = 1;
}

int
hydro_hash_init(hydro_hash_state *state, const char ctx[HYDRO_CONTEXTBYTES],
                const uint8_t key[HYDRO_KEYBYTES])
{
    if (state == NULL || ctx == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    HYDRO_INTERNAL_WIPE_OBJECT(state);
    if (hydro_internal_hash_setup(state->root_st, ctx, key) != 0) {
        return -1;
    }
    hydro_internal_hash_start(state);

    return 0;
}

int
hydro_hash_update(hydro_hash_state *state, const void *in, size_t in_len)
{
    if (state == NULL || (in == NULL && in_len > 0)) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (state->initialized != 1) {
        return HYDRO_INTERNAL_MISUSE(BAD_STATE);
    }
    hydro_internal_hash_absorb(state, hydro_internal_in(in, in_len), in_len);

    return 0;
}

int
hydro_hash_final(hydro_hash_state *state, uint8_t *out, size_t out_len)
{
    if (state == NULL || out == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (out_len < HYDRO_HASH_BYTES_MIN) {
        return HYDRO_INTERNAL_MISUSE(BAD_LENGTH);
    }
    if (state->initialized != 1) {
        return HYDRO_INTERNAL_MISUSE(BAD_STATE);
    }
    hydro_internal_hash_finish(state, hydro_internal_out(out, out_len), out_len);

    return 0;
}

int
hydro_hash_hash(uint8_t *out, size_t out_len, const void *in, size_t in_len,
                const char ctx[HYDRO_CONTEXTBYTES], const uint8_t key[HYDRO_KEYBYTES])
{
    uint8_t *buf;
    uint64_t st[25];

    if (out == NULL || (in == NULL && in_len > 0) || ctx == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (out_len < HYDRO_HASH_BYTES_MIN) {
        return HYDRO_INTERNAL_MISUSE(BAD_LENGTH);
    }
    buf = hydro_internal_out(out, out_len);
    if (hydro_internal_hash_setup(st, ctx, key) != 0) {
        hydro_internal_memset(buf, 0, out_len);
        return -1;
    }
    hydro_internal_deck_absorb(st, hydro_internal_in(in, in_len), in_len,
                               HYDRO_INTERNAL_TRAILER_EMPTY);
    hydro_internal_deck_squeeze_final(st, buf, out_len);

    return 0;
}

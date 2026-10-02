#define HYDRO_INTERNAL_MODE_DETERMINISTIC  0x01
#define HYDRO_INTERNAL_MODE_KEY_ONLY       0x02
#define HYDRO_INTERNAL_MODE_HASH_UNKEYED   0x0a
#define HYDRO_INTERNAL_MODE_HASH_KEYED     0x0b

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

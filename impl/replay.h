/*
 * A sliding window, like in RFC 6479.
 * Words are cleared when the window moves over them.
 */

__unsafe static inline uint64_t *__counted_by(word_count)
hydro_internal_replay_bitmap(const hydro_replay_window *win, size_t word_count)
{
    (void) word_count;

    return __unsafe_forge_bidi_indexable(uint64_t *, win->bitmap, word_count * sizeof(uint64_t));
}

__unsafe static inline bool
hydro_internal_replay_configured(const hydro_replay_window *win)
{
    return win->bitmap != NULL && win->word_count >= 2;
}

static bool
hydro_internal_replay_fresh(const hydro_replay_window *win, uint64_t msg_id)
{
    const size_t    word_count = win->word_count;
    const uint64_t *bitmap     = hydro_internal_replay_bitmap(win, word_count);
    const uint64_t  bit        = (uint64_t) 1 << (msg_id & 63);

    if (win->has_floor != 0 && msg_id <= win->floor_id) {
        return false;
    }
    if (win->has_max == 0 || msg_id > win->max_msg_id) {
        return true;
    }
    if (win->max_msg_id - msg_id >= (uint64_t) (word_count - 1) * 64) {
        return false;
    }
    return (bitmap[(size_t) ((msg_id >> 6) % word_count)] & bit) == 0;
}

static void
hydro_internal_replay_mark(hydro_replay_window *win, uint64_t msg_id)
{
    const size_t   word_count = win->word_count;
    uint64_t      *bitmap     = hydro_internal_replay_bitmap(win, word_count);
    const uint64_t block      = msg_id >> 6;
    uint64_t       to_clear   = 0;
    uint64_t       i;

    if (win->has_max != 0 && msg_id > win->max_msg_id) {
        to_clear = HYDRO_INTERNAL_MIN(block - (win->max_msg_id >> 6), (uint64_t) word_count);
    }
    for (i = 0; i < to_clear; i++) {
        bitmap[(size_t) ((block - i) % word_count)] = 0;
    }
    bitmap[(size_t) (block % word_count)] |= (uint64_t) 1 << (msg_id & 63);
    if (win->has_max == 0 || msg_id > win->max_msg_id) {
        win->max_msg_id = msg_id;
        win->has_max    = 1;
    }
}

__unsafe static void
hydro_internal_replay_install(hydro_replay_window *win, uint64_t *bitmap, size_t word_count)
{
    win->bitmap     = bitmap;
    win->word_count = word_count;
}

static int
hydro_internal_replay_setup(hydro_replay_window *win, uint64_t *bitmap, size_t word_count,
                            bool has_floor, uint64_t floor_msg_id)
{
    const uint64_t count = word_count;
    uint64_t      *words;

    if (win == NULL || bitmap == NULL || count < 2 || count - 1 > UINT64_MAX / 64 ||
        word_count > SIZE_MAX / sizeof(uint64_t)) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    HYDRO_INTERNAL_WIPE_OBJECT(win);
    hydro_internal_replay_install(win, bitmap, word_count);
    win->has_floor = has_floor ? 1 : 0;
    win->floor_id  = floor_msg_id;
    words          = hydro_internal_replay_bitmap(win, word_count);
    hydro_internal_wipe_lanes(words, word_count);

    return 0;
}

int
hydro_replay_init(hydro_replay_window *win, uint64_t *bitmap, size_t word_count)
{
    return hydro_internal_replay_setup(win, bitmap, word_count, false, 0);
}

int
hydro_replay_init_floor(hydro_replay_window *win, uint64_t *bitmap, size_t word_count,
                        uint64_t floor_msg_id)
{
    return hydro_internal_replay_setup(win, bitmap, word_count, true, floor_msg_id);
}

int
hydro_replay_accept(hydro_replay_window *win, uint64_t msg_id)
{
    if (win == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (!hydro_internal_replay_configured(win)) {
        return HYDRO_INTERNAL_MISUSE(BAD_STATE);
    }
    if (!hydro_internal_replay_fresh(win, msg_id)) {
        return -1;
    }
    hydro_internal_replay_mark(win, msg_id);

    return 0;
}

int
hydro_session_decrypt_at_window(const hydro_session *session, hydro_replay_window *win, void *m,
                                size_t m_maxlen, const uint8_t *c, size_t clen, uint64_t msg_id,
                                const void *ad, size_t adlen)
{
    if (win == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (hydro_internal_decrypt_check(session, m, m_maxlen, c, clen, ad, adlen) != 0) {
        return -1;
    }
    if (!hydro_internal_replay_configured(win)) {
        return HYDRO_INTERNAL_MISUSE(BAD_STATE);
    }
    if (!hydro_internal_replay_fresh(win, msg_id)) {
        hydro_memzero(m, clen - HYDRO_TAGBYTES);
        return -1;
    }
    if (hydro_session_decrypt_at(session, m, m_maxlen, c, clen, msg_id, ad, adlen) != 0) {
        return -1;
    }
    hydro_internal_replay_mark(win, msg_id);

    return 0;
}

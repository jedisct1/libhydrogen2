/*
 * What the Responder has before it gets the first message from the Initiator.
 * There is only a key for the other direction, not a session, so nothing can be sent too early.
 */

static void
hydro_internal_pending_setup(hydro_session_pending *pending, hydro_session *session,
                             hydro_role role, uint8_t peer_found, size_t peer_index)
{
    HYDRO_INTERNAL_WIPE_OBJECT(pending);
    hydro_internal_split_session(session, &pending->rx, pending->tx_key, pending->binding, role);
    pending->role       = (uint8_t) role;
    pending->peer_found = peer_found;
    pending->peer_index = peer_index;
}

int
hydro_session_split_pending(hydro_session *session, hydro_session_pending *pending,
                            hydro_role role)
{
    if (session == NULL || pending == NULL ||
        (role != HYDRO_ROLE_INITIATOR && role != HYDRO_ROLE_RESPONDER)) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (!hydro_internal_session_keyed(session)) {
        return HYDRO_INTERNAL_MISUSE(BAD_STATE);
    }
    hydro_internal_pending_setup(pending, session, role, 1, SIZE_MAX);

    return 0;
}

void
hydro_session_pending_wipe(hydro_session_pending *pending)
{
    if (pending == NULL) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    HYDRO_INTERNAL_WIPE_OBJECT(pending);
}

static void
hydro_internal_pending_promote(hydro_session_pending *pending, hydro_session_pair *pair)
{
    pair->rx = pending->rx;
    hydro_internal_direction_setup(&pair->tx, pending->tx_key, (hydro_role) pending->role);
    hydro_internal_memcpy(pair->binding, pending->binding, HYDRO_SESSION_BINDINGBYTES);
    HYDRO_INTERNAL_WIPE_OBJECT(pending);
}

/* Messages are always decrypted, so that the time it takes doesn't say if the client is known. */
int
hydro_session_admit(hydro_session_pending *pending, hydro_session_pair *pair,
                    size_t *peer_index_out, void *m, size_t m_maxlen, const uint8_t *c, size_t clen,
                    const void *ad, size_t adlen)
{
    uint64_t st[25];
    uint32_t ok;

    if (pending == NULL || pair == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (hydro_internal_decrypt_check(&pending->rx, m, m_maxlen, c, clen, ad, adlen) != 0) {
        return -1;
    }
    hydro_internal_copy_lanes(st, pending->rx.st, 25);
    ok = hydro_internal_open(st, m, c, clen, ad, adlen, pending->peer_found);
    if (peer_index_out != NULL) {
        *peer_index_out = ok == 1U ? pending->peer_index : SIZE_MAX;
    }
    if (ok == 1U) {
        hydro_internal_session_commit(&pending->rx, st);
        hydro_internal_pending_promote(pending, pair);
    }
    hydro_internal_wipe_lanes(st, 25);

    return ok == 1U ? 0 : -1;
}

int
hydro_session_admit_at(hydro_session_pending *pending, hydro_session_pair *pair,
                       size_t *peer_index_out, hydro_replay_window *win, void *m, size_t m_maxlen,
                       const uint8_t *c, size_t clen, uint64_t msg_id, const void *ad, size_t adlen)
{
    uint64_t st[25];
    uint32_t ok = 0;

    if (pending == NULL || pair == NULL || win == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (hydro_internal_decrypt_check(&pending->rx, m, m_maxlen, c, clen, ad, adlen) != 0) {
        return -1;
    }
    if (!hydro_internal_replay_configured(win) || win->has_max != 0) {
        return HYDRO_INTERNAL_MISUSE(BAD_STATE);
    }
    if (hydro_internal_replay_fresh(win, msg_id)) {
        hydro_internal_at_setup(st, &pending->rx, msg_id);
        ok = hydro_internal_open(st, m, c, clen, ad, adlen, pending->peer_found);
        hydro_internal_wipe_lanes(st, 25);
    } else {
        hydro_memzero(m, clen - HYDRO_TAGBYTES);
    }
    if (peer_index_out != NULL) {
        *peer_index_out = ok == 1U ? pending->peer_index : SIZE_MAX;
    }
    if (ok != 1U) {
        return -1;
    }
    hydro_internal_replay_mark(win, msg_id);
    hydro_internal_pending_promote(pending, pair);

    return 0;
}

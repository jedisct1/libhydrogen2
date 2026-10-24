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

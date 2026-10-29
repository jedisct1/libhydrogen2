/* A box is a header, a nonce, the ciphertext, then the tag. */
#define HYDRO_INTERNAL_BOX_PREFIXBYTES (HYDRO_HEADERBYTES + HYDRO_SESSION_NONCEBYTES)

static void
hydro_internal_secretbox_setup(uint64_t      st[25],
                               const uint8_t prefix[HYDRO_INTERNAL_BOX_PREFIXBYTES],
                               uint64_t msg_id, const char ctx[HYDRO_CONTEXTBYTES],
                               const uint8_t key[HYDRO_KEYBYTES])
{
    uint8_t msg_id_le[8];

    hydro_internal_nonce_setup(st, key, HYDRO_INTERNAL_MODE_SECRETBOX, ctx,
                               &prefix[HYDRO_HEADERBYTES]);
    hydro_internal_store64_le(msg_id_le, msg_id);
    hydro_internal_absorb_chunk(st, msg_id_le, sizeof msg_id_le, HYDRO_INTERNAL_TRAILER_AT);
}

int
hydro_secretbox_encrypt(uint8_t *c, size_t c_maxlen, const void *m, size_t mlen, uint64_t msg_id,
                        const char ctx[HYDRO_CONTEXTBYTES], const uint8_t key[HYDRO_KEYBYTES])
{
    const uint8_t *nothing = hydro_internal_in(NULL, 0);
    uint8_t       *out;
    uint64_t       st[25];

    if (c == NULL || (m == NULL && mlen > 0) || ctx == NULL || key == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (c_maxlen < HYDRO_SECRETBOX_HEADERBYTES || mlen > c_maxlen - HYDRO_SECRETBOX_HEADERBYTES) {
        return HYDRO_INTERNAL_MISUSE(BAD_LENGTH);
    }
    if (key[0] != HYDRO_SUITE_ID) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    out = hydro_internal_out(c, mlen + HYDRO_SECRETBOX_HEADERBYTES);
    if ((const void *) c == m) {
        hydro_internal_move(out, mlen + HYDRO_SECRETBOX_HEADERBYTES, HYDRO_INTERNAL_BOX_PREFIXBYTES,
                            0, mlen);
    } else {
        hydro_internal_memcpy(&out[HYDRO_INTERNAL_BOX_PREFIXBYTES], hydro_internal_in(m, mlen),
                              mlen);
    }
    hydro_internal_memcpy(out, key, HYDRO_HEADERBYTES);
    hydro_random_buf(&out[HYDRO_HEADERBYTES], HYDRO_SESSION_NONCEBYTES);
    hydro_internal_secretbox_setup(st, out, msg_id, ctx, key);
    hydro_internal_bo_encrypt(st, &out[HYDRO_INTERNAL_BOX_PREFIXBYTES], mlen, nothing, 0,
                              &out[HYDRO_INTERNAL_BOX_PREFIXBYTES + mlen]);
    hydro_internal_wipe_lanes(st, 25);

    return 0;
}

int
hydro_secretbox_decrypt_keyring(void *m, size_t m_maxlen, const uint8_t *c, size_t clen,
                                uint64_t msg_id, const char ctx[HYDRO_CONTEXTBYTES],
                                const uint8_t *keys, size_t key_count)
{
    const uint8_t *nothing = hydro_internal_in(NULL, 0);
    const uint8_t *in;
    const uint8_t *ring;
    uint8_t       *out;
    uint8_t        prefix[HYDRO_INTERNAL_BOX_PREFIXBYTES];
    uint8_t        tag[HYDRO_TAGBYTES];
    uint64_t       st[25];
    uint64_t       inner[HYDRO_INTERNAL_INNERLANES];
    size_t         mlen;
    size_t         i;
    bool           tried = false;
    uint32_t       ok    = 0;

    if (c == NULL || ctx == NULL || keys == NULL || (m == NULL && m_maxlen > 0) ||
        !hydro_internal_count_ok(key_count, HYDRO_KEYBYTES)) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (clen < HYDRO_SECRETBOX_HEADERBYTES || clen - HYDRO_SECRETBOX_HEADERBYTES > m_maxlen) {
        return -1;
    }
    mlen = clen - HYDRO_SECRETBOX_HEADERBYTES;
    ring = hydro_internal_in(keys, key_count * HYDRO_KEYBYTES);
    in   = hydro_internal_in(c, clen);
    out  = hydro_internal_out(m, mlen);
    hydro_internal_memcpy(prefix, in, sizeof prefix);
    hydro_internal_memcpy(tag, &in[clen - sizeof tag], sizeof tag);
    if (m == (const void *) c) {
        hydro_internal_move(hydro_internal_out(m, clen), clen, 0, HYDRO_INTERNAL_BOX_PREFIXBYTES,
                            mlen);
    } else {
        hydro_internal_memcpy(out, &in[HYDRO_INTERNAL_BOX_PREFIXBYTES], mlen);
    }
    for (i = 0; i < key_count && ok == 0; i++) {
        const uint8_t *key = &ring[i * HYDRO_KEYBYTES];

        if (!hydro_internal_header_match(prefix, key)) {
            continue;
        }
        if (tried) {
            /* Undo what the previous key did. */
            hydro_internal_bo_xor(inner, tag, out, mlen);
        }
        hydro_internal_secretbox_setup(st, prefix, msg_id, ctx, key);
        hydro_internal_copy_lanes(inner, &st[16], HYDRO_INTERNAL_INNERLANES);
        ok    = hydro_internal_bo_decrypt(st, out, mlen, nothing, 0, tag);
        tried = true;
    }
    hydro_internal_wipe_lanes(st, 25);
    hydro_internal_wipe_lanes(inner, HYDRO_INTERNAL_INNERLANES);

    if (ok == 0) {
        hydro_internal_memset(out, 0, mlen);
    }

    return ok == 1U ? 0 : -1;
}

int
hydro_secretbox_decrypt(void *m, size_t m_maxlen, const uint8_t *c, size_t clen, uint64_t msg_id,
                        const char ctx[HYDRO_CONTEXTBYTES], const uint8_t key[HYDRO_KEYBYTES])
{
    return hydro_secretbox_decrypt_keyring(m, m_maxlen, c, clen, msg_id, ctx, key, 1);
}

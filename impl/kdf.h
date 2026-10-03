static void
hydro_internal_kdf_setup(hydro_session *session, const char label[8], uint64_t subkey_id,
                         const char    ctx[HYDRO_CONTEXTBYTES],
                         const uint8_t master_key[HYDRO_KEYBYTES])
{
    uint8_t block[8 + 8];

    hydro_internal_copy_label(block, label);
    hydro_internal_store64_le(&block[8], subkey_id);
    hydro_internal_keyed_setup(session->st, master_key, HYDRO_INTERNAL_MODE_KDF, ctx);
    hydro_internal_session_start(session, true);
    hydro_session_absorb(session, block, sizeof block);
}

int
hydro_kdf_derive_bytes(uint8_t *out, size_t out_len, uint64_t subkey_id,
                       const char ctx[HYDRO_CONTEXTBYTES], const uint8_t master_key[HYDRO_KEYBYTES])
{
    const uint64_t len = out_len;
    hydro_session  session;
    int            ret;

    if ((out == NULL && out_len > 0) || ctx == NULL || master_key == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (len > UINT64_MAX - HYDRO_TAGBYTES) {
        return HYDRO_INTERNAL_MISUSE(BAD_LENGTH);
    }
    if (master_key[0] != HYDRO_SUITE_ID) {
        hydro_internal_memset(hydro_internal_out(out, out_len), 0, out_len);
        return -1;
    }
    hydro_internal_kdf_setup(&session, "kdf_raw_", subkey_id, ctx, master_key);
    ret = hydro_session_squeeze(&session, out, out_len);
    hydro_session_wipe(&session);

    return ret;
}

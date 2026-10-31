/*
 * A record is made with two chains.
 * The first one starts from the password, and has `opslimit_base` steps.
 * The second one starts from the end of the first one, and goes up to `opslimit_curr`. It can be extended without the password.
 */

#define HYDRO_INTERNAL_PWHASH_CHAINBYTES 64

static void
hydro_internal_pwhash_chain(uint8_t       chain[HYDRO_INTERNAL_PWHASH_CHAINBYTES],
                            const uint8_t salt[HYDRO_PWHASH_SALTBYTES], const char label[8],
                            uint64_t first, uint64_t end)
{
    uint64_t       st[25];
    uint8_t        label_bytes[8];
    uint64_t       step;
    const uint64_t salt_lo = hydro_internal_load64_le(salt);
    const uint64_t salt_hi = hydro_internal_load64_le(&salt[8]);
    uint64_t       label_lane;
    int            i;

    hydro_internal_copy_label(label_bytes, label);
    label_lane = hydro_internal_load64_le(label_bytes);
    for (i = 0; i < 8; i++) {
        st[17 + i] = hydro_internal_load64_le(&chain[8 * i]);
    }
    for (step = first; step < end; step++) {
        st[0] = step;
        st[1] = salt_lo;
        st[2] = salt_hi;
        st[3] = label_lane;
        for (i = 4; i < 17; i++) {
            st[i] = 0;
        }
        hydro_internal_keccak12(st);
    }
    for (i = 0; i < 8; i++) {
        hydro_internal_store64_le(&chain[8 * i], st[17 + i]);
    }
    hydro_internal_wipe_lanes(st, 25);
}

static void
hydro_internal_pwhash_expand(uint8_t *out, size_t out_len,
                             const uint8_t chain[HYDRO_INTERNAL_PWHASH_CHAINBYTES],
                             const char    label[8])
{
    uint8_t input[8];

    hydro_internal_copy_label(input, label);
    hydro_internal_prf(out, out_len, chain, HYDRO_INTERNAL_PWHASH_CHAINBYTES, input, sizeof input,
                       HYDRO_INTERNAL_TRAILER_EMPTY);
}

static void
hydro_internal_pwhash_start(uint8_t chain[HYDRO_INTERNAL_PWHASH_CHAINBYTES], const uint8_t *prefix,
                            size_t prefix_len, const char *passwd, size_t passwd_len)
{
    uint64_t st[25];

    hydro_internal_duplex_setup(st, hydro_internal_in(NULL, 0), 0, prefix, prefix_len,
                                HYDRO_INTERNAL_TRAILER_EMPTY);
    hydro_internal_deck_absorb(st, hydro_internal_in(passwd, passwd_len), passwd_len,
                               HYDRO_INTERNAL_TRAILER_EMPTY);
    hydro_internal_deck_squeeze_final(st, chain, HYDRO_INTERNAL_PWHASH_CHAINBYTES);
}

static void
hydro_internal_pwhash_deterministic_chain(uint8_t     chain[HYDRO_INTERNAL_PWHASH_CHAINBYTES],
                                          const char *passwd, size_t passwd_len,
                                          const char     ctx[HYDRO_CONTEXTBYTES],
                                          const uint8_t *master_key,
                                          const uint8_t  salt[HYDRO_PWHASH_SALTBYTES],
                                          uint64_t       opslimit)
{
    uint8_t        prefix[1 + 8 + 1 + HYDRO_KEYBYTES + HYDRO_CONTEXTBYTES + HYDRO_PWHASH_SALTBYTES];
    uint8_t *const mk_block = &prefix[1 + 8];

    prefix[0] = HYDRO_SUITE_ID;
    hydro_internal_copy_label(&prefix[1], "pwh_det_");
    if (master_key != NULL) {
        mk_block[0] = 1;
        hydro_internal_memcpy(&mk_block[1], master_key, HYDRO_KEYBYTES);
    } else {
        hydro_internal_memset(mk_block, 0, 1 + HYDRO_KEYBYTES);
    }
    hydro_internal_copy_label(&mk_block[1 + HYDRO_KEYBYTES], ctx);
    hydro_internal_memcpy(&mk_block[1 + HYDRO_KEYBYTES + HYDRO_CONTEXTBYTES], salt,
                          HYDRO_PWHASH_SALTBYTES);
    hydro_internal_pwhash_start(chain, prefix, sizeof prefix, passwd, passwd_len);
    hydro_internal_wipe(prefix, sizeof prefix);
    hydro_internal_pwhash_chain(chain, salt, "pwh_detc", 0, opslimit);
}

int
hydro_pwhash_deterministic(uint8_t derived_key[HYDRO_KEYBYTES], const char *passwd,
                           size_t passwd_len, const char ctx[HYDRO_CONTEXTBYTES],
                           const uint8_t master_key[HYDRO_KEYBYTES],
                           const uint8_t salt[HYDRO_PWHASH_SALTBYTES], uint64_t opslimit)
{
    uint8_t chain[HYDRO_INTERNAL_PWHASH_CHAINBYTES];
    uint8_t raw_id[4];

    if (derived_key == NULL || (passwd == NULL && passwd_len > 0) || ctx == NULL || salt == NULL ||
        opslimit < 1) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (master_key != NULL && master_key[0] != HYDRO_SUITE_ID) {
        hydro_internal_wipe(derived_key, HYDRO_KEYBYTES);
        return -1;
    }
    hydro_internal_pwhash_deterministic_chain(chain, passwd, passwd_len, ctx, master_key, salt,
                                              opslimit);
    hydro_internal_pwhash_expand(&derived_key[HYDRO_HEADERBYTES], 32, chain, "pwh_dkey");
    hydro_internal_pwhash_expand(raw_id, sizeof raw_id, chain, "pwh_dkid");
    hydro_internal_header_set(derived_key, hydro_internal_nonzero_key_id(raw_id));
    hydro_internal_wipe(chain, sizeof chain);
    hydro_internal_wipe(raw_id, sizeof raw_id);

    return 0;
}

int
hydro_pwhash_deterministic_bytes(uint8_t *out, size_t out_len, const char *passwd,
                                 size_t passwd_len, const char ctx[HYDRO_CONTEXTBYTES],
                                 const uint8_t master_key[HYDRO_KEYBYTES],
                                 const uint8_t salt[HYDRO_PWHASH_SALTBYTES], uint64_t opslimit)
{
    uint8_t *buf;
    uint8_t  chain[HYDRO_INTERNAL_PWHASH_CHAINBYTES];

    if ((out == NULL && out_len > 0) || (passwd == NULL && passwd_len > 0) || ctx == NULL ||
        salt == NULL || opslimit < 1) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    buf = hydro_internal_out(out, out_len);
    if (master_key != NULL && master_key[0] != HYDRO_SUITE_ID) {
        hydro_internal_memset(buf, 0, out_len);
        return -1;
    }
    hydro_internal_pwhash_deterministic_chain(chain, passwd, passwd_len, ctx, master_key, salt,
                                              opslimit);
    hydro_internal_pwhash_expand(buf, out_len, chain, "pwh_draw");
    hydro_internal_wipe(chain, sizeof chain);

    return 0;
}

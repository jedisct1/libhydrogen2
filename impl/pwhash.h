/*
 * A record is made with two chains.
 * The first one starts from the password, and has `opslimit_base` steps.
 * The second one starts from the end of the first one, and goes up to `opslimit_curr`. It can be extended without the password.
 */

#define HYDRO_INTERNAL_PWHASH_CHAINBYTES 64
#define HYDRO_INTERNAL_PWHASH_CTX        "hydro_pw"

/* What a record contains, after 3 zeros. */
#define HYDRO_INTERNAL_PWHASH_BASE        3
#define HYDRO_INTERNAL_PWHASH_CURR        (HYDRO_INTERNAL_PWHASH_BASE + 8)
#define HYDRO_INTERNAL_PWHASH_SALT        (HYDRO_INTERNAL_PWHASH_CURR + 8)
#define HYDRO_INTERNAL_PWHASH_PROOF       (HYDRO_INTERNAL_PWHASH_SALT + HYDRO_PWHASH_SALTBYTES)
#define HYDRO_INTERNAL_PWHASH_MASK \
    (HYDRO_INTERNAL_PWHASH_PROOF + HYDRO_INTERNAL_PWHASH_CHAINBYTES)
#define HYDRO_INTERNAL_PWHASH_PARAMSBYTES (HYDRO_INTERNAL_PWHASH_MASK + 32)

HYDRO_INTERNAL_STATIC_ASSERT(pwhash_storedbytes,
                             HYDRO_PWHASH_STOREDBYTES == HYDRO_SECRETBOX_HEADERBYTES +
                                                             HYDRO_INTERNAL_PWHASH_PARAMSBYTES);

typedef struct hydro_internal_pwhash_params {
    uint64_t opslimit_base;
    uint64_t opslimit_curr;
    uint8_t  salt[HYDRO_PWHASH_SALTBYTES];
    uint8_t  proof[HYDRO_INTERNAL_PWHASH_CHAINBYTES];
    uint8_t  wrapped_mask[32];
} hydro_internal_pwhash_params;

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
hydro_internal_pwhash_expand(uint8_t *__counted_by(out_len) out, size_t out_len,
                             const uint8_t chain[HYDRO_INTERNAL_PWHASH_CHAINBYTES],
                             const char label[8])
{
    uint8_t input[8];

    hydro_internal_copy_label(input, label);
    hydro_internal_prf(out, out_len, chain, HYDRO_INTERNAL_PWHASH_CHAINBYTES, input, sizeof input,
                       HYDRO_INTERNAL_TRAILER_EMPTY);
}

static void
hydro_internal_pwhash_start(uint8_t chain[HYDRO_INTERNAL_PWHASH_CHAINBYTES],
                            const uint8_t *__counted_by(prefix_len) prefix, size_t prefix_len,
                            const char *_Nullable passwd, size_t passwd_len)
{
    uint64_t st[25];

    hydro_internal_duplex_setup(st, hydro_internal_in(NULL, 0), 0, prefix, prefix_len,
                                HYDRO_INTERNAL_TRAILER_EMPTY);
    hydro_internal_deck_absorb(st, hydro_internal_in_chars(passwd, passwd_len), passwd_len,
                               HYDRO_INTERNAL_TRAILER_EMPTY);
    hydro_internal_deck_squeeze_final(st, chain, HYDRO_INTERNAL_PWHASH_CHAINBYTES);
}

static void
hydro_internal_pwhash_deterministic_chain(
    uint8_t chain[HYDRO_INTERNAL_PWHASH_CHAINBYTES], const char *_Nullable passwd,
    size_t passwd_len, const char ctx[HYDRO_CONTEXTBYTES],
    const uint8_t *_Nullable __counted_by_or_null(HYDRO_KEYBYTES) master_key,
    const uint8_t salt[HYDRO_PWHASH_SALTBYTES], uint64_t opslimit)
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

static void
hydro_internal_pwhash_base_chain(uint8_t chain[HYDRO_INTERNAL_PWHASH_CHAINBYTES],
                                 const char *_Nullable passwd, size_t passwd_len,
                                 const uint8_t salt[HYDRO_PWHASH_SALTBYTES], uint64_t opslimit)
{
    uint8_t prefix[1 + 8 + HYDRO_PWHASH_SALTBYTES];

    prefix[0] = HYDRO_SUITE_ID;
    hydro_internal_copy_label(&prefix[1], "pwh_init");
    hydro_internal_memcpy(&prefix[1 + 8], salt, HYDRO_PWHASH_SALTBYTES);
    hydro_internal_pwhash_start(chain, prefix, sizeof prefix, passwd, passwd_len);
    hydro_internal_pwhash_chain(chain, salt, "pwh_base", 0, opslimit);
}

static void
hydro_internal_pwhash_xor_mask(uint8_t       mask[32],
                               const uint8_t proof[HYDRO_INTERNAL_PWHASH_CHAINBYTES])
{
    uint8_t stream[32];

    hydro_internal_pwhash_expand(stream, sizeof stream, proof, "pwh_wrap");
    hydro_internal_xor(mask, stream, sizeof stream);
    hydro_internal_wipe(stream, sizeof stream);
}

/* This key stays the same when a record is upgraded, or gets a new master key. */
static void
hydro_internal_pwhash_static_key(uint8_t       static_key[HYDRO_KEYBYTES],
                                 const uint8_t h_base[HYDRO_INTERNAL_PWHASH_CHAINBYTES],
                                 const uint8_t random_mask[32], const char ctx[HYDRO_CONTEXTBYTES])
{
    uint8_t root[32];
    uint8_t input[8 + HYDRO_CONTEXTBYTES];
    uint8_t raw_id[4];

    hydro_internal_pwhash_expand(root, sizeof root, h_base, "pwh_skey");
    hydro_internal_xor(root, random_mask, sizeof root);
    hydro_internal_copy_label(&input[8], ctx);
    hydro_internal_copy_label(input, "pwh_ssec");
    hydro_internal_prf(&static_key[HYDRO_HEADERBYTES], 32, root, sizeof root, input, sizeof input,
                       HYDRO_INTERNAL_TRAILER_EMPTY);
    hydro_internal_copy_label(input, "pwh_skid");
    hydro_internal_prf(raw_id, sizeof raw_id, root, sizeof root, input, sizeof input,
                       HYDRO_INTERNAL_TRAILER_EMPTY);
    hydro_internal_header_set(static_key, hydro_internal_nonzero_key_id(raw_id));
    hydro_internal_wipe(root, sizeof root);
}

/* The caller has to check the master key. The encryption can't fail after that. */
static int
hydro_internal_pwhash_seal(uint8_t                             stored[HYDRO_PWHASH_STOREDBYTES],
                           const hydro_internal_pwhash_params *params,
                           const uint8_t                       master_key[HYDRO_KEYBYTES])
{
    uint8_t packed[HYDRO_INTERNAL_PWHASH_PARAMSBYTES];
    int     ret;

    hydro_internal_memset(packed, 0, HYDRO_INTERNAL_PWHASH_BASE);
    hydro_internal_store64_le(&packed[HYDRO_INTERNAL_PWHASH_BASE], params->opslimit_base);
    hydro_internal_store64_le(&packed[HYDRO_INTERNAL_PWHASH_CURR], params->opslimit_curr);
    hydro_internal_memcpy(&packed[HYDRO_INTERNAL_PWHASH_SALT], params->salt, sizeof params->salt);
    hydro_internal_memcpy(&packed[HYDRO_INTERNAL_PWHASH_PROOF], params->proof,
                          sizeof params->proof);
    hydro_internal_memcpy(&packed[HYDRO_INTERNAL_PWHASH_MASK], params->wrapped_mask,
                          sizeof params->wrapped_mask);
    ret = hydro_secretbox_encrypt(stored, HYDRO_PWHASH_STOREDBYTES, packed, sizeof packed, 0,
                                  HYDRO_INTERNAL_PWHASH_CTX, master_key);
    hydro_internal_wipe(packed, sizeof packed);

    return ret;
}

static int
hydro_internal_pwhash_open(hydro_internal_pwhash_params *params,
                           const uint8_t                 stored[HYDRO_PWHASH_STOREDBYTES],
                           const uint8_t *__counted_by(key_count * HYDRO_KEYBYTES) master_keys,
                           size_t key_count)
{
    uint8_t packed[HYDRO_INTERNAL_PWHASH_PARAMSBYTES];
    int     ret;

    ret = hydro_secretbox_decrypt_keyring(packed, sizeof packed, stored, HYDRO_PWHASH_STOREDBYTES,
                                          0, HYDRO_INTERNAL_PWHASH_CTX, master_keys, key_count);
    HYDRO_INTERNAL_PUBLIC(packed, HYDRO_INTERNAL_PWHASH_SALT);
    params->opslimit_base = hydro_internal_load64_le(&packed[HYDRO_INTERNAL_PWHASH_BASE]);
    params->opslimit_curr = hydro_internal_load64_le(&packed[HYDRO_INTERNAL_PWHASH_CURR]);
    hydro_internal_memcpy(params->salt, &packed[HYDRO_INTERNAL_PWHASH_SALT], sizeof params->salt);
    hydro_internal_memcpy(params->proof, &packed[HYDRO_INTERNAL_PWHASH_PROOF],
                          sizeof params->proof);
    hydro_internal_memcpy(params->wrapped_mask, &packed[HYDRO_INTERNAL_PWHASH_MASK],
                          sizeof params->wrapped_mask);
    if (packed[0] != 0 || packed[1] != 0 || packed[2] != 0 || params->opslimit_base < 1 ||
        params->opslimit_base > params->opslimit_curr) {
        ret = -1;
    }
    hydro_internal_wipe(packed, sizeof packed);
    if (ret != 0) {
        HYDRO_INTERNAL_WIPE_OBJECT(params);
    }
    return ret;
}

static int
hydro_internal_pwhash_check(uint8_t h_base[HYDRO_INTERNAL_PWHASH_CHAINBYTES],
                            const hydro_internal_pwhash_params *params,
                            const char *_Nullable passwd, size_t passwd_len, uint64_t opslimit_max)
{
    uint8_t  proof[HYDRO_INTERNAL_PWHASH_CHAINBYTES];
    uint32_t ok;

    if (params->opslimit_curr > opslimit_max) {
        return -1;
    }
    hydro_internal_pwhash_base_chain(h_base, passwd, passwd_len, params->salt,
                                     params->opslimit_base);
    hydro_internal_pwhash_expand(proof, sizeof proof, h_base, "pwh_vrfy");
    hydro_internal_pwhash_chain(proof, params->salt, "pwh_upgr", params->opslimit_base,
                                params->opslimit_curr);
    ok = hydro_internal_ct_equal(proof, params->proof, sizeof proof);
    hydro_internal_wipe(proof, sizeof proof);
    if (!hydro_internal_verdict(ok)) {
        hydro_internal_wipe(h_base, HYDRO_INTERNAL_PWHASH_CHAINBYTES);
        return -1;
    }
    return 0;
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

int
hydro_pwhash_create(uint8_t stored[HYDRO_PWHASH_STOREDBYTES],
                    uint8_t static_key_out[HYDRO_KEYBYTES], const char *passwd, size_t passwd_len,
                    const char    ctx[HYDRO_CONTEXTBYTES],
                    const uint8_t master_key[HYDRO_KEYBYTES], uint64_t opslimit)
{
    hydro_internal_pwhash_params params;
    uint8_t                      h_base[HYDRO_INTERNAL_PWHASH_CHAINBYTES];
    uint8_t                      random_mask[32];
    int                          ret;

    if (stored == NULL || (passwd == NULL && passwd_len > 0) || master_key == NULL ||
        (static_key_out == NULL) != (ctx == NULL) || opslimit < 1) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (master_key[0] != HYDRO_SUITE_ID) {
        hydro_internal_wipe(stored, HYDRO_PWHASH_STOREDBYTES);
        if (static_key_out != NULL) {
            hydro_internal_wipe(static_key_out, HYDRO_KEYBYTES);
        }
        return -1;
    }
    hydro_random_buf(params.salt, sizeof params.salt);
    hydro_random_buf(random_mask, sizeof random_mask);
    params.opslimit_base = opslimit;
    params.opslimit_curr = opslimit;
    hydro_internal_pwhash_base_chain(h_base, passwd, passwd_len, params.salt, opslimit);
    hydro_internal_pwhash_expand(params.proof, sizeof params.proof, h_base, "pwh_vrfy");
    hydro_internal_memcpy(params.wrapped_mask, random_mask, sizeof random_mask);
    hydro_internal_pwhash_xor_mask(params.wrapped_mask, params.proof);
    ret = hydro_internal_pwhash_seal(stored, &params, master_key);
    if (static_key_out != NULL && ctx != NULL) {
        hydro_internal_pwhash_static_key(static_key_out, h_base, random_mask, ctx);
    }
    HYDRO_INTERNAL_WIPE_OBJECT(&params);
    hydro_internal_wipe(h_base, sizeof h_base);
    hydro_internal_wipe(random_mask, sizeof random_mask);

    return ret;
}

int
hydro_pwhash_verify_keyring(const uint8_t *stored, size_t stored_len, const char *passwd,
                            size_t passwd_len, const uint8_t *master_keys, size_t master_key_count,
                            uint64_t opslimit_max)
{
    hydro_internal_pwhash_params params;
    uint8_t                      h_base[HYDRO_INTERNAL_PWHASH_CHAINBYTES];
    int                          ret;

    if (stored == NULL || (passwd == NULL && passwd_len > 0) || master_keys == NULL ||
        !hydro_internal_count_ok(master_key_count, HYDRO_KEYBYTES) || opslimit_max < 1) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (stored_len != HYDRO_PWHASH_STOREDBYTES) {
        return -1;
    }
    if (hydro_internal_pwhash_open(
            &params, hydro_internal_in(stored, HYDRO_PWHASH_STOREDBYTES),
            hydro_internal_in(master_keys, master_key_count * HYDRO_KEYBYTES),
            master_key_count) != 0) {
        return -1;
    }
    ret = hydro_internal_pwhash_check(h_base, &params, passwd, passwd_len, opslimit_max);
    HYDRO_INTERNAL_WIPE_OBJECT(&params);
    hydro_internal_wipe(h_base, sizeof h_base);

    return ret;
}

int
hydro_pwhash_verify(const uint8_t *stored, size_t stored_len, const char *passwd, size_t passwd_len,
                    const uint8_t master_key[HYDRO_KEYBYTES], uint64_t opslimit_max)
{
    return hydro_pwhash_verify_keyring(stored, stored_len, passwd, passwd_len, master_key, 1,
                                       opslimit_max);
}

int
hydro_pwhash_derive_static_key(uint8_t static_key[HYDRO_KEYBYTES], const uint8_t *stored,
                               size_t stored_len, const char *passwd, size_t passwd_len,
                               const char    ctx[HYDRO_CONTEXTBYTES],
                               const uint8_t master_key[HYDRO_KEYBYTES],
                               uint64_t      opslimit_max)
{
    hydro_internal_pwhash_params params;
    uint8_t                      h_base[HYDRO_INTERNAL_PWHASH_CHAINBYTES];
    int                          ret;

    if (static_key == NULL || stored == NULL || (passwd == NULL && passwd_len > 0) || ctx == NULL ||
        master_key == NULL || opslimit_max < 1) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (stored_len != HYDRO_PWHASH_STOREDBYTES) {
        return -1;
    }
    ret = hydro_internal_pwhash_open(&params, hydro_internal_in(stored, HYDRO_PWHASH_STOREDBYTES),
                                     master_key, 1);
    if (ret == 0) {
        ret = hydro_internal_pwhash_check(h_base, &params, passwd, passwd_len, opslimit_max);
    }
    if (ret == 0) {
        hydro_internal_pwhash_xor_mask(params.wrapped_mask, params.proof);
        hydro_internal_pwhash_static_key(static_key, h_base, params.wrapped_mask, ctx);
    } else {
        hydro_internal_wipe(static_key, HYDRO_KEYBYTES);
    }
    HYDRO_INTERNAL_WIPE_OBJECT(&params);
    hydro_internal_wipe(h_base, sizeof h_base);

    return ret;
}

int
hydro_pwhash_reencrypt(uint8_t *stored, size_t stored_len,
                       const uint8_t master_key[HYDRO_KEYBYTES],
                       const uint8_t new_master_key[HYDRO_KEYBYTES])
{
    hydro_internal_pwhash_params params;
    int                          ret;

    if (stored == NULL || master_key == NULL || new_master_key == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (stored_len != HYDRO_PWHASH_STOREDBYTES) {
        return -1;
    }
    if (new_master_key[0] != HYDRO_SUITE_ID ||
        hydro_internal_pwhash_open(&params, hydro_internal_in(stored, HYDRO_PWHASH_STOREDBYTES),
                                   master_key, 1) != 0) {
        return -1;
    }
    ret = hydro_internal_pwhash_seal(hydro_internal_out(stored, HYDRO_PWHASH_STOREDBYTES), &params,
                                     new_master_key);
    HYDRO_INTERNAL_WIPE_OBJECT(&params);

    return ret;
}

int
hydro_pwhash_upgrade(uint8_t *stored, size_t stored_len,
                     const uint8_t master_key[HYDRO_KEYBYTES], uint64_t opslimit_new)
{
    hydro_internal_pwhash_params params;
    int                          ret = -1;

    if (stored == NULL || master_key == NULL || opslimit_new < 1) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (stored_len != HYDRO_PWHASH_STOREDBYTES) {
        return -1;
    }
    if (hydro_internal_pwhash_open(&params, hydro_internal_in(stored, HYDRO_PWHASH_STOREDBYTES),
                                   master_key, 1) != 0) {
        return -1;
    }
    if (opslimit_new >= params.opslimit_curr) {
        hydro_internal_pwhash_xor_mask(params.wrapped_mask, params.proof);
        hydro_internal_pwhash_chain(params.proof, params.salt, "pwh_upgr", params.opslimit_curr,
                                    opslimit_new);
        hydro_internal_pwhash_xor_mask(params.wrapped_mask, params.proof);
        params.opslimit_curr = opslimit_new;
        ret = hydro_internal_pwhash_seal(hydro_internal_out(stored, HYDRO_PWHASH_STOREDBYTES),
                                         &params, master_key);
    }
    HYDRO_INTERNAL_WIPE_OBJECT(&params);

    return ret;
}

int
hydro_pwhash_inspect(hydro_pwhash_info *info, const uint8_t *stored, size_t stored_len,
                     const uint8_t *master_keys, size_t master_key_count, uint64_t target_opslimit)
{
    hydro_internal_pwhash_params params;
    const uint8_t               *record;
    const uint8_t               *ring;
    size_t                       i;
    int                          ret = -1;

    if (info == NULL || stored == NULL || master_keys == NULL ||
        !hydro_internal_count_ok(master_key_count, HYDRO_KEYBYTES) || target_opslimit < 1) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (stored_len != HYDRO_PWHASH_STOREDBYTES) {
        return -1;
    }
    record = hydro_internal_in(stored, HYDRO_PWHASH_STOREDBYTES);
    ring   = hydro_internal_in(master_keys, master_key_count * HYDRO_KEYBYTES);
    HYDRO_INTERNAL_WIPE_OBJECT(info);
    info->master_key_index = SIZE_MAX;
    for (i = 0; i < master_key_count && ret != 0; i++) {
        ret = hydro_internal_pwhash_open(&params, record, &ring[i * HYDRO_KEYBYTES], 1);
        if (ret == 0) {
            info->opslimit_base      = params.opslimit_base;
            info->opslimit_curr      = params.opslimit_curr;
            info->effective_opslimit = params.opslimit_curr > target_opslimit ? params.opslimit_curr
                                                                              : target_opslimit;
            info->needs_rebase       = info->opslimit_base < info->effective_opslimit;
            info->master_key_index   = i;
        }
    }
    HYDRO_INTERNAL_WIPE_OBJECT(&params);

    return ret;
}

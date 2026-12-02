/* Keys, boxes, and the first packet of a handshake start with the suite, then the key ID. */

static inline bool
hydro_internal_header_match(const uint8_t header[HYDRO_HEADERBYTES],
                            const uint8_t key[HYDRO_HEADERBYTES])
{
    return key[0] == HYDRO_SUITE_ID &&
           hydro_internal_ct_equal(header, key, HYDRO_HEADERBYTES) == 1U;
}

/* 0 is for anonymous keys. */
static inline uint32_t
hydro_internal_nonzero_key_id(const uint8_t raw_id[4])
{
    const uint32_t key_id = hydro_internal_load32_le(raw_id);

    return key_id | (~hydro_internal_ct_nonzero_mask(key_id, hydro_internal_optblocker) & 1U);
}

static inline void
hydro_internal_header_set(uint8_t header[HYDRO_HEADERBYTES], uint32_t key_id)
{
    header[0] = HYDRO_SUITE_ID;
    hydro_internal_store32_le(&header[1], key_id);
}

static inline bool
hydro_internal_count_ok(size_t count, size_t elem_bytes)
{
    return count >= 1 && count <= SIZE_MAX / elem_bytes;
}

uint8_t
hydro_header_suite_id(const uint8_t hdr[HYDRO_HEADERBYTES])
{
    if (hdr == NULL) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    return hdr[0];
}

uint32_t
hydro_header_key_id(const uint8_t hdr[HYDRO_HEADERBYTES])
{
    if (hdr == NULL) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    return hydro_internal_load32_le(&hdr[1]);
}

void
hydro_header_set_key_id(uint8_t hdr[HYDRO_HEADERBYTES], uint32_t key_id)
{
    if (hdr == NULL) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    hydro_internal_store32_le(&hdr[1], key_id);
}

static void
hydro_internal_labeled_setup(uint64_t st[25], const uint8_t key[32], const char label[8],
                             uint8_t trailer)
{
    uint8_t block[1 + 8];

    block[0] = HYDRO_SUITE_ID;
    hydro_internal_copy_label(&block[1], label);
    hydro_internal_duplex_setup(st, key, 32, block, sizeof block, trailer);
}

/* The secret part of the key can have up to 128 bytes. */
static void
hydro_internal_expand_seed(uint8_t *__counted_by(HYDRO_HEADERBYTES + secret_len) key,
                           size_t secret_len, const uint8_t seed[HYDRO_SEEDBYTES],
                           const char secret_label[8], const char id_label[8])
{
    uint64_t st[25];
    uint8_t  label[8];
    uint8_t  raw_id[4];

    hydro_internal_labeled_setup(st, seed, secret_label, HYDRO_INTERNAL_TRAILER_INIT);
    hydro_internal_extract(&key[HYDRO_HEADERBYTES], secret_len, st, 0);
    hydro_internal_copy_label(label, id_label);
    hydro_internal_absorb_chunk(st, label, sizeof label, HYDRO_INTERNAL_TRAILER_AD_ONLY);
    hydro_internal_extract(raw_id, sizeof raw_id, st, 0);
    hydro_internal_header_set(key, hydro_internal_nonzero_key_id(raw_id));
    hydro_internal_wipe_lanes(st, 25);
}

void
hydro_keygen_deterministic(uint8_t key[HYDRO_KEYBYTES], const uint8_t seed[HYDRO_SEEDBYTES])
{
    if (key == NULL || seed == NULL) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    hydro_internal_expand_seed(key, 32, seed, "sym_kgen", "sym_kid_");
}

void
hydro_keygen(uint8_t key[HYDRO_KEYBYTES])
{
    uint8_t seed[HYDRO_SEEDBYTES];

    if (key == NULL) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    hydro_random_buf(seed, sizeof seed);
    hydro_keygen_deterministic(key, seed);
    hydro_internal_wipe(seed, sizeof seed);
}

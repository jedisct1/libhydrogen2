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

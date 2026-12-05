static void
hydro_internal_ct_copy(uint8_t *__counted_by(len) dst, const uint8_t *__counted_by(len) src,
                       size_t len, uint32_t mask)
{
    size_t i;

    for (i = 0; i < len; i++) {
        dst[i] ^= (uint8_t) (mask & (uint32_t) (dst[i] ^ src[i]));
    }
}

/*
 * Allows hydro_internal_stream_read() to read the output in any order.
 * The state can't be used for anything else after that.
 */
static inline void
hydro_internal_stream_start(uint64_t st[25])
{
    st[16] ^= hydro_internal_trailer_lane(HYDRO_INTERNAL_TRAILER_COUNTER, true);
}

/* `index` is the first block to read. */
static void
hydro_internal_stream_read(uint8_t *__counted_by(len) out, size_t len, const uint64_t st[25],
                           uint64_t index)
{
    uint64_t scratch[25];
    size_t   n = 0;

    hydro_internal_memset(out, 0, len);
    if (index == 0) {
        n = HYDRO_INTERNAL_MIN(len, HYDRO_INTERNAL_BLOCKBYTES);
        hydro_internal_xor_state(out, n, st, 0);
        index = 1;
    }
    if (n < len) {
        hydro_internal_xor_counter_blocks(&out[n], len - n, scratch, &st[16], index);
        hydro_internal_wipe_lanes(scratch, 25);
    }
}

void
hydro_memzero(void *pnt, size_t len)
{
    if (pnt == NULL && len > 0) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    hydro_internal_wipe(hydro_internal_out(pnt, len), len);
}

bool
hydro_equal(const void *b1_, const void *b2_, size_t len)
{
    if (len > 0 && (b1_ == NULL || b2_ == NULL)) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    /* Comparing something with itself is probably a mistake. */
    if (b1_ == b2_) {
        return false;
    }
    return hydro_internal_ct_equal(hydro_internal_in(b1_, len), hydro_internal_in(b2_, len), len) ==
           1U;
}

/* '0' + x, or 'a' + x - 10 */
static inline uint8_t
hydro_internal_hex_digit(uint32_t x)
{
    return (uint8_t) (0x30U + x + (((9U - x) >> 8) & 39U));
}

char *
hydro_bin2hex(char *hex, size_t hex_maxlen, const uint8_t *bin, size_t bin_len)
{
    const uint32_t zero = hydro_internal_optblocker;
    const uint8_t *in;
    uint8_t       *out;
    uint32_t       x;
    size_t         i;

    if (hex == NULL || (bin == NULL && bin_len > 0)) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    if (bin_len > (SIZE_MAX - 1) / 2 || hex_maxlen < bin_len * 2 + 1) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_LENGTH);
    }
    in  = hydro_internal_in(bin, bin_len);
    out = hydro_internal_out(hex, bin_len * 2 + 1);
    for (i = 0; i < bin_len; i++) {
        x              = in[i] ^ zero;
        out[2 * i]     = hydro_internal_hex_digit(x >> 4);
        out[2 * i + 1] = hydro_internal_hex_digit(x & (15U ^ zero));
    }
    out[2 * bin_len] = 0;

    return hex;
}

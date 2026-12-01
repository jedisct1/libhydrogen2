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

/* Returns more than 15 if this is not a digit. */
static inline uint32_t
hydro_internal_hex_value(uint8_t c, uint32_t zero)
{
    const uint32_t digit     = (c ^ zero) ^ 0x30U;
    const uint32_t alpha     = (((c ^ zero) | 0x20U) ^ 0x60U) - 1U;
    const uint32_t digit_bad = (9U - digit) >> 8;
    const uint32_t alpha_bad = ((5U - alpha) | alpha) >> 8;

    return (digit | digit_bad) & ((alpha + 10U) | alpha_bad);
}

static bool
hydro_internal_is_ignored(const char *_Nullable ignore, uint8_t c)
{
    if (ignore == NULL || c == 0) {
        return false;
    }
    for (; *ignore != 0; ignore++) {
        if ((uint8_t) *ignore == c) {
            return true;
        }
    }
    return false;
}

/* Returns the number of bytes, or -1. `*end` is where it stopped in `hex`. */
static int
hydro_internal_hex2bin(uint8_t *__counted_by(bin_maxlen) bin, size_t bin_maxlen,
                       const uint8_t *__counted_by(hex_len) hex, size_t hex_len,
                       const char *_Nullable ignore, size_t *end)
{
    const uint32_t zero    = hydro_internal_optblocker;
    size_t         bin_pos = 0;
    size_t         pos     = 0;
    uint32_t       hi, lo;
    bool           ok = true;

    while (pos < hex_len) {
        hi = hydro_internal_hex_value(hex[pos], zero);
        if (hi > 15U) {
            if (!hydro_internal_is_ignored(ignore, hex[pos])) {
                break;
            }
            pos++;
            continue;
        }
        lo = pos + 1 < hex_len ? hydro_internal_hex_value(hex[pos + 1], zero) : 0xffffffffU;
        if (lo > 15U || bin_pos >= bin_maxlen || bin_pos >= (size_t) INT_MAX) {
            ok = false;
            break;
        }
        bin[bin_pos++] = (uint8_t) ((hi << 4) | lo);
        pos += 2;
    }
    *end = pos;
    if (!ok) {
        hydro_internal_memset(bin, 0, bin_pos);
        return -1;
    }
    return (int) bin_pos;
}

/* Safe C can't describe `hex_end_p`. */
__unsafe int
hydro_hex2bin(uint8_t *bin, size_t bin_maxlen, const char *hex, size_t hex_len, const char *ignore,
              const char **hex_end_p)
{
    const uint8_t *in;
    uint8_t       *out;
    size_t         end;
    int            bin_len;

    if ((bin == NULL && bin_maxlen > 0) || (hex == NULL && hex_len > 0)) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    in      = hydro_internal_in_chars(hex, hex_len);
    out     = hydro_internal_out(bin, bin_maxlen);
    bin_len = hydro_internal_hex2bin(out, bin_maxlen, in, hex_len, ignore, &end);
    if (hex_end_p == NULL && bin_len >= 0 && end != hex_len) {
        hydro_internal_memset(out, 0, (size_t) bin_len);
        return -1;
    }
    if (hex_end_p != NULL) {
        *hex_end_p = NULL;
        if (bin_len >= 0) {
            *hex_end_p = end == 0 ? hex : __unsafe_forge_null_terminated(const char *, in + end);
        }
    }
    return bin_len;
}

/* This writes the whole block, to hide where the padding starts. */
int
hydro_pad(unsigned char *buf, size_t unpadded_buflen, size_t blocksize, size_t max_buflen)
{
    const uint32_t zero = hydro_internal_optblocker;
    uint8_t       *block;
    size_t         pad_len;
    size_t         len;
    size_t         i;
    uint32_t       is_first;
    uint32_t       mask = 0U;

    if (buf == NULL || blocksize == 0) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    /* The length can be a secret, and the time a division takes depends on it. */
    if ((blocksize & (blocksize - 1)) == 0) {
        pad_len = blocksize - (unpadded_buflen & (blocksize - 1));
    } else {
        pad_len = blocksize - unpadded_buflen % blocksize;
    }
    if (unpadded_buflen > max_buflen || pad_len > max_buflen - unpadded_buflen ||
        unpadded_buflen > (size_t) INT_MAX || pad_len > (size_t) INT_MAX - unpadded_buflen) {
        return HYDRO_INTERNAL_MISUSE(BAD_LENGTH);
    }
    len   = unpadded_buflen + pad_len;
    block = &hydro_internal_out(buf, len)[len - blocksize];
    for (i = blocksize; i > 0; i--) {
        is_first =
            ~hydro_internal_ct_nonzero_mask((uint32_t) ((blocksize - i) ^ (pad_len - 1)), zero);
        block[i - 1] = (uint8_t) ((block[i - 1] & mask) | (0x80U & is_first));
        mask |= is_first;
    }
    return (int) len;
}

int
hydro_unpad(const unsigned char *buf, size_t padded_buflen, size_t blocksize)
{
    const uint32_t zero = hydro_internal_optblocker;
    const uint32_t one  = 1U ^ zero;
    const uint8_t *block;
    size_t         i;
    uint32_t       seen  = zero;
    uint32_t       zeros = 0U;
    uint32_t       valid = 0U;

    if (buf == NULL || blocksize == 0) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (padded_buflen < blocksize || padded_buflen % blocksize != 0 ||
        padded_buflen > (size_t) INT_MAX) {
        return -1;
    }
    block = &hydro_internal_in(buf, padded_buflen)[padded_buflen - blocksize];
    for (i = blocksize; i > 0; i--) {
        seen |= block[i - 1];
        zeros += ((seen - 1U) >> 8) & one;
        valid |= (seen ^ 0x80U) - 1U;
    }
    valid = 0U - ((valid >> 8) & one);

    return (int) (((uint32_t) padded_buflen - zeros) & valid) - 1;
}

/*
 * The rounds of Keccak-p[1600], for one or several states at once.
 *
 * X is the prefix of the operations to use, and X##_V is the type of a lane, or of a vector with that lane from every state.
 *
 *   X##_XOR5(a, b, c, d, e)  a ^ b ^ c ^ d ^ e
 *   X##_THETA(a, b)          a ^ (b <<< 1)
 *   X##_RHO(a, b, n)         (a ^ b) <<< n
 *   X##_CHI(a, b, c)         a ^ (~b & c)
 *   X##_IOTA(a, rc)          a ^ rc
 */

#define HYDRO_INTERNAL_KECCAK_ROUNDS 12

/* The last 12 rounds of Keccak-f[1600]. */
static const uint64_t hydro_internal_keccak_rc[HYDRO_INTERNAL_KECCAK_ROUNDS] = {
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

/* Computes the row `y` from the input lanes `i`, rotated by `r`. */
#define HYDRO_INTERNAL_KECCAK_ROW(X, out, in, d, y, i0, r0, i1, r1, i2, r2, i3, r3, i4, r4) \
    do {                                                                                    \
        const X##_V b0   = X##_RHO(in[i0], d[(i0) % 5], r0);                                \
        const X##_V b1   = X##_RHO(in[i1], d[(i1) % 5], r1);                                \
        const X##_V b2   = X##_RHO(in[i2], d[(i2) % 5], r2);                                \
        const X##_V b3   = X##_RHO(in[i3], d[(i3) % 5], r3);                                \
        const X##_V b4   = X##_RHO(in[i4], d[(i4) % 5], r4);                                \
        out[5 * (y)]     = X##_CHI(b0, b1, b2);                                             \
        out[5 * (y) + 1] = X##_CHI(b1, b2, b3);                                             \
        out[5 * (y) + 2] = X##_CHI(b2, b3, b4);                                             \
        out[5 * (y) + 3] = X##_CHI(b3, b4, b0);                                             \
        out[5 * (y) + 4] = X##_CHI(b4, b0, b1);                                             \
    } while (0)

#define HYDRO_INTERNAL_KECCAK_ROUND(X, out, in, rc)                                          \
    do {                                                                                     \
        const X##_V c0   = X##_XOR5(in[0], in[5], in[10], in[15], in[20]);                   \
        const X##_V c1   = X##_XOR5(in[1], in[6], in[11], in[16], in[21]);                   \
        const X##_V c2   = X##_XOR5(in[2], in[7], in[12], in[17], in[22]);                   \
        const X##_V c3   = X##_XOR5(in[3], in[8], in[13], in[18], in[23]);                   \
        const X##_V c4   = X##_XOR5(in[4], in[9], in[14], in[19], in[24]);                   \
        X##_V       d[5];                                                                    \
        d[0] = X##_THETA(c4, c1);                                                            \
        d[1] = X##_THETA(c0, c2);                                                            \
        d[2] = X##_THETA(c1, c3);                                                            \
        d[3] = X##_THETA(c2, c4);                                                            \
        d[4] = X##_THETA(c3, c0);                                                            \
        HYDRO_INTERNAL_KECCAK_ROW(X, out, in, d, 0, 0, 0, 6, 44, 12, 43, 18, 21, 24, 14);    \
        HYDRO_INTERNAL_KECCAK_ROW(X, out, in, d, 1, 3, 28, 9, 20, 10, 3, 16, 45, 22, 61);    \
        HYDRO_INTERNAL_KECCAK_ROW(X, out, in, d, 2, 1, 1, 7, 6, 13, 25, 19, 8, 20, 18);      \
        HYDRO_INTERNAL_KECCAK_ROW(X, out, in, d, 3, 4, 27, 5, 36, 11, 10, 17, 15, 23, 56);   \
        HYDRO_INTERNAL_KECCAK_ROW(X, out, in, d, 4, 2, 62, 8, 55, 14, 39, 15, 41, 21, 2);    \
        out[0] = X##_IOTA(out[0], rc);                                                       \
    } while (0)

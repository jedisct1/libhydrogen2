/*
 * ML-KEM-768, but with other hash functions than in FIPS 203.
 *
 * Coefficients are only reduced when they have to be. Comments say how large they can be.
 * Products are divided by 2^16 (Montgomery).
 *
 * Only hydro_internal_mlkem_sample_uniform() has branches that depend on its input, and that input is public.
 */

#define HYDRO_INTERNAL_MLKEM_N        256
#define HYDRO_INTERNAL_MLKEM_K        3
#define HYDRO_INTERNAL_MLKEM_Q        3329
#define HYDRO_INTERNAL_MLKEM_POLYBYTES 384 /* 12 bits per coefficient */
#define HYDRO_INTERNAL_MLKEM_UBYTES   320 /* 10 bits */
#define HYDRO_INTERNAL_MLKEM_VBYTES   128 /* 4 bits */
#define HYDRO_INTERNAL_MLKEM_EKBYTES  1184
#define HYDRO_INTERNAL_MLKEM_CTBYTES  1088
#define HYDRO_INTERNAL_MLKEM_SSBYTES  32
#define HYDRO_INTERNAL_MLKEM_PRFBYTES 128

HYDRO_INTERNAL_STATIC_ASSERT(mlkem_ekbytes, HYDRO_INTERNAL_MLKEM_EKBYTES ==
                                                HYDRO_INTERNAL_MLKEM_K *
                                                        HYDRO_INTERNAL_MLKEM_POLYBYTES +
                                                    32);
HYDRO_INTERNAL_STATIC_ASSERT(mlkem_ctbytes,
                             HYDRO_INTERNAL_MLKEM_CTBYTES ==
                                 HYDRO_INTERNAL_MLKEM_K * HYDRO_INTERNAL_MLKEM_UBYTES +
                                     HYDRO_INTERNAL_MLKEM_VBYTES);

#ifdef HYDRO_TEST_STD_PRIMITIVES
#    include "../tests/std_mlkem.h"
#else
#    include "mlkem768_hash.h"
#endif

/* x / 2^16. The result is below 2q if x < q * 2^16. */
static inline uint32_t
hydro_internal_mlkem_mont(uint32_t x)
{
    return (x + ((x * 3327U) & 0xffffU) * HYDRO_INTERNAL_MLKEM_Q) >> 16;
}

/* x mod q, if x < 2^16. */
static inline uint16_t
hydro_internal_mlkem_reduce(uint32_t x)
{
    return (uint16_t) (x - ((x * 20159U) >> 26) * HYDRO_INTERNAL_MLKEM_Q);
}

static void
hydro_internal_mlkem_reduce_all(uint16_t p[HYDRO_INTERNAL_MLKEM_N])
{
    int i;

    for (i = 0; i < HYDRO_INTERNAL_MLKEM_N; i++) {
        p[i] = hydro_internal_mlkem_reduce(p[i]);
    }
}

/* 17^bitrev(i) * 2^16 */
static const uint16_t hydro_internal_mlkem_zetas[128] = {
        2285, 2571, 2970, 1812, 1493, 1422,  287,  202, 3158,  622, 1577,  182,
         962, 2127, 1855, 1468,  573, 2004,  264,  383, 2500, 1458, 1727, 3199,
        2648, 1017,  732,  608, 1787,  411, 3124, 1758, 1223,  652, 2777, 1015,
        2036, 1491, 3047, 1785,  516, 3321, 3009, 2663, 1711, 2167,  126, 1469,
        2476, 3239, 3058,  830,  107, 1908, 3082, 2378, 2931,  961, 1821, 2604,
         448, 2264,  677, 2054, 2226,  430,  555,  843, 2078,  871, 1550,  105,
         422,  587,  177, 3094, 3038, 2869, 1574, 1653, 3083,  778, 1159, 3182,
        2552, 1483, 2727, 1119, 1739,  644, 2457,  349,  418,  329, 3173, 3254,
         817, 1097,  603,  610, 1322, 2044, 1864,  384, 2114, 3193, 1218, 1994,
        2455,  220, 2142, 1670, 2144, 1799, 2051,  794, 1819, 2475, 2459,  478,
        3221, 3021,  996,  991,  958, 1869, 1522, 1628
};

/* The input can be a bit larger than q. The output is below q. */
static void
hydro_internal_mlkem_ntt(uint16_t p[HYDRO_INTERNAL_MLKEM_N])
{
    uint32_t zeta;
    uint32_t t;
    int      k = 1;
    int      len, start, j;

    /* Every layer adds up to 2q, so this ends below 16q, which still fits in 16 bits. */
    for (len = 128; len >= 2; len >>= 1) {
        for (start = 0; start < HYDRO_INTERNAL_MLKEM_N; start += 2 * len) {
            zeta = hydro_internal_mlkem_zetas[k++];
            for (j = start; j < start + len; j++) {
                t          = hydro_internal_mlkem_mont(zeta * p[j + len]);
                p[j + len] = (uint16_t) (p[j] + 2 * HYDRO_INTERNAL_MLKEM_Q - t);
                p[j]       = (uint16_t) (p[j] + t);
            }
        }
    }
    hydro_internal_mlkem_reduce_all(p);
}

/* Also multiplies by 2^16. The output is below 2q. */
static void
hydro_internal_mlkem_invntt(uint16_t p[HYDRO_INTERNAL_MLKEM_N])
{
    uint32_t zeta;
    uint32_t a, b;
    int      k = 127;
    int      len, start, j;

    /* The limit doubles after every layer, so values are also reduced in the middle. */
    hydro_internal_mlkem_reduce_all(p);
    for (len = 2; len <= 128; len <<= 1) {
        for (start = 0; start < HYDRO_INTERNAL_MLKEM_N; start += 2 * len) {
            zeta = hydro_internal_mlkem_zetas[k--];
            for (j = start; j < start + len; j++) {
                a          = p[j];
                b          = p[j + len];
                p[j]       = (uint16_t) (a + b);
                p[j + len] = (uint16_t) hydro_internal_mlkem_mont(
                    zeta * (b + 8 * HYDRO_INTERNAL_MLKEM_Q - a));
            }
        }
        if (len == 16) {
            hydro_internal_mlkem_reduce_all(p);
        }
    }
    for (j = 0; j < HYDRO_INTERNAL_MLKEM_N; j++) {
        p[j] = (uint16_t) hydro_internal_mlkem_mont((uint32_t) p[j] * 1441U); /* 2^32 / 128 mod q */
    }
}

/* acc += a * b / 2^16, which adds up to 2q. */
static void
hydro_internal_mlkem_mul_acc(uint16_t       acc[HYDRO_INTERNAL_MLKEM_N],
                             const uint16_t a[HYDRO_INTERNAL_MLKEM_N],
                             const uint16_t b[HYDRO_INTERNAL_MLKEM_N])
{
    uint32_t a0, a1, b0, b1;
    uint32_t zeta;
    int      i;

    for (i = 0; i < HYDRO_INTERNAL_MLKEM_N; i += 2) {
        a0   = a[i];
        a1   = a[i + 1];
        b0   = b[i];
        b1   = b[i + 1];
        zeta = hydro_internal_mlkem_zetas[64 + i / 4];
        if ((i & 2) != 0) {
            zeta = HYDRO_INTERNAL_MLKEM_Q - zeta;
        }
        acc[i]     = (uint16_t) (acc[i] + hydro_internal_mlkem_mont(
                                          a0 * b0 + hydro_internal_mlkem_mont(a1 * b1) * zeta));
        acc[i + 1] = (uint16_t) (acc[i + 1] + hydro_internal_mlkem_mont(a0 * b1 + a1 * b0));
    }
}

static void
hydro_internal_mlkem_zero(uint16_t p[HYDRO_INTERNAL_MLKEM_N])
{
    int i;

    for (i = 0; i < HYDRO_INTERNAL_MLKEM_N; i++) {
        p[i] = 0;
    }
}

/* SampleNTT() */
static void
hydro_internal_mlkem_sample_uniform(uint16_t p[HYDRO_INTERNAL_MLKEM_N], const uint8_t rho[32],
                                    int x, int y)
{
    hydro_internal_mlkem_xof xof;
    /* A group of 3 bytes can be split between two blocks. */
    uint8_t  buf[2 + HYDRO_INTERNAL_MLKEM_XOF_READBYTES];
    size_t   len = 0;
    size_t   pos = 0;
    uint32_t d1, d2;
    int      i = 0;

    HYDRO_INTERNAL_PUBLIC(rho, 32);
    hydro_internal_mlkem_xof_start(&xof, rho, (uint8_t) x, (uint8_t) y);
    while (i < HYDRO_INTERNAL_MLKEM_N) {
        if (len - pos < 3) {
            hydro_internal_move(buf, sizeof buf, 0, pos, len - pos);
            len -= pos;
            pos = 0;
            hydro_internal_mlkem_xof_read(&xof, &buf[len]);
            len += HYDRO_INTERNAL_MLKEM_XOF_READBYTES;
        }
        d1 = (uint32_t) buf[pos] | ((uint32_t) (buf[pos + 1] & 15) << 8);
        d2 = ((uint32_t) buf[pos + 1] >> 4) | ((uint32_t) buf[pos + 2] << 4);
        pos += 3;
        /*
         * A value that is too large gets overwritten.
         * A branch would be slow here, because it can't be predicted.
         */
        p[i] = (uint16_t) d1;
        i += d1 < HYDRO_INTERNAL_MLKEM_Q;
        if (i < HYDRO_INTERNAL_MLKEM_N) {
            p[i] = (uint16_t) d2;
            i += d2 < HYDRO_INTERNAL_MLKEM_Q;
        }
    }
}

/* SamplePolyCBD() with eta = 2. The output is between q - 2 and q + 2. */
static void
hydro_internal_mlkem_sample_noise(uint16_t p[HYDRO_INTERNAL_MLKEM_N], const uint8_t sigma[32],
                                  int n)
{
    uint8_t  buf[HYDRO_INTERNAL_MLKEM_PRFBYTES];
    uint32_t pairs;
    int      i, j;

    hydro_internal_mlkem_prf(buf, sigma, (uint8_t) n);
    for (i = 0; i < HYDRO_INTERNAL_MLKEM_N / 8; i++) {
        pairs = hydro_internal_load32_le(&buf[4 * i]);
        pairs = (pairs & 0x55555555U) + ((pairs >> 1) & 0x55555555U);
        for (j = 0; j < 8; j++) {
            p[8 * i + j] =
                (uint16_t) (HYDRO_INTERNAL_MLKEM_Q + (pairs & 3U) - ((pairs >> 2) & 3U));
            pairs >>= 4;
        }
    }
    hydro_internal_wipe(buf, sizeof buf);
}

static void
hydro_internal_mlkem_add_noise(uint16_t p[HYDRO_INTERNAL_MLKEM_N],
                               uint16_t tmp[HYDRO_INTERNAL_MLKEM_N], const uint8_t sigma[32], int n)
{
    int i;

    hydro_internal_mlkem_sample_noise(tmp, sigma, n);
    for (i = 0; i < HYDRO_INTERNAL_MLKEM_N; i++) {
        p[i] = (uint16_t) (p[i] + tmp[i]);
    }
}

static void
hydro_internal_mlkem_encode12(uint8_t        out[HYDRO_INTERNAL_MLKEM_POLYBYTES],
                              const uint16_t p[HYDRO_INTERNAL_MLKEM_N])
{
    uint32_t a, b;
    int      i;

    for (i = 0; i < HYDRO_INTERNAL_MLKEM_N / 2; i++) {
        a              = hydro_internal_mlkem_reduce(p[2 * i]);
        b              = hydro_internal_mlkem_reduce(p[2 * i + 1]);
        out[3 * i]     = (uint8_t) a;
        out[3 * i + 1] = (uint8_t) ((a >> 8) | (b << 4));
        out[3 * i + 2] = (uint8_t) (b >> 4);
    }
}

/* Returns 1 if every coefficient is below q, 0 otherwise. */
static uint32_t
hydro_internal_mlkem_decode12(uint16_t      p[HYDRO_INTERNAL_MLKEM_N],
                              const uint8_t in[HYDRO_INTERNAL_MLKEM_POLYBYTES])
{
    uint32_t a, b;
    uint32_t too_large = 0U;
    int      i;

    for (i = 0; i < HYDRO_INTERNAL_MLKEM_N / 2; i++) {
        a = (uint32_t) in[3 * i] | ((uint32_t) (in[3 * i + 1] & 15) << 8);
        b = ((uint32_t) in[3 * i + 1] >> 4) | ((uint32_t) in[3 * i + 2] << 4);
        too_large |= (HYDRO_INTERNAL_MLKEM_Q - 1 - a) | (HYDRO_INTERNAL_MLKEM_Q - 1 - b);
        p[2 * i]     = (uint16_t) a;
        p[2 * i + 1] = (uint16_t) b;
    }
    return 1U ^ (too_large >> 31);
}

/* round(x * 2^10 / q) mod 2^10 */
static inline uint32_t
hydro_internal_mlkem_compress10(uint32_t x)
{
    const uint32_t n = ((uint32_t) hydro_internal_mlkem_reduce(x) << 10) + HYDRO_INTERNAL_MLKEM_Q / 2;

    /* This can be 1 too high. A 64-bit multiplication would be exact, but takes a variable time on Cortex-M3. */
    const uint32_t t = (n * 630U) >> 21;

    return (t - ((n - t * HYDRO_INTERNAL_MLKEM_Q) >> 31)) & 0x3ffU;
}

/* round(x * 2^d / q) mod 2^d, with d <= 4 */
static inline uint32_t
hydro_internal_mlkem_compress(uint32_t x, int d)
{
    const uint32_t n = ((uint32_t) hydro_internal_mlkem_reduce(x) << d) + HYDRO_INTERNAL_MLKEM_Q / 2 + 1;

    return ((n * 80635U) >> 28) & ((1U << d) - 1U);
}

static void
hydro_internal_mlkem_encode_u(uint8_t        out[HYDRO_INTERNAL_MLKEM_UBYTES],
                              const uint16_t p[HYDRO_INTERNAL_MLKEM_N])
{
    uint32_t t[4];
    int      i, j;

    for (i = 0; i < HYDRO_INTERNAL_MLKEM_N / 4; i++) {
        for (j = 0; j < 4; j++) {
            t[j] = hydro_internal_mlkem_compress10(p[4 * i + j]);
        }
        out[5 * i]     = (uint8_t) t[0];
        out[5 * i + 1] = (uint8_t) ((t[0] >> 8) | (t[1] << 2));
        out[5 * i + 2] = (uint8_t) ((t[1] >> 6) | (t[2] << 4));
        out[5 * i + 3] = (uint8_t) ((t[2] >> 4) | (t[3] << 6));
        out[5 * i + 4] = (uint8_t) (t[3] >> 2);
    }
}

static void
hydro_internal_mlkem_decode_u(uint16_t      p[HYDRO_INTERNAL_MLKEM_N],
                              const uint8_t in[HYDRO_INTERNAL_MLKEM_UBYTES])
{
    uint32_t b[5];
    uint32_t t[4];
    int      i, j;

    for (i = 0; i < HYDRO_INTERNAL_MLKEM_N / 4; i++) {
        for (j = 0; j < 5; j++) {
            b[j] = in[5 * i + j];
        }
        t[0] = b[0] | (b[1] << 8);
        t[1] = (b[1] >> 2) | (b[2] << 6);
        t[2] = (b[2] >> 4) | (b[3] << 4);
        t[3] = (b[3] >> 6) | (b[4] << 2);
        for (j = 0; j < 4; j++) {
            p[4 * i + j] =
                (uint16_t) (((t[j] & 0x3ffU) * HYDRO_INTERNAL_MLKEM_Q + (1U << 9)) >> 10);
        }
    }
}

/* Gives rho || sigma. */
static void
hydro_internal_mlkem_expand_d(uint8_t seeds[64], const uint8_t d[32])
{
    uint8_t in[32 + 1];

    hydro_internal_memcpy(in, d, 32);
    in[32] = HYDRO_INTERNAL_MLKEM_K;
    hydro_internal_mlkem_g(seeds, in, sizeof in);
    hydro_internal_wipe(in, sizeof in);
}

static void
hydro_internal_mlkem_expand_m(uint8_t k_coins[64], const uint8_t m[32],
                              const uint8_t ek[HYDRO_INTERNAL_MLKEM_EKBYTES])
{
    uint8_t in[32 + 32];

    hydro_internal_memcpy(in, m, 32);
    hydro_internal_mlkem_h(&in[32], ek, HYDRO_INTERNAL_MLKEM_EKBYTES);
    hydro_internal_mlkem_g(k_coins, in, sizeof in);
    hydro_internal_wipe(in, sizeof in);
}

static void
hydro_internal_mlkem_matrix_row(uint16_t acc[HYDRO_INTERNAL_MLKEM_N],
                                uint16_t tmp[HYDRO_INTERNAL_MLKEM_N], const uint8_t rho[32],
                                uint16_t vec[HYDRO_INTERNAL_MLKEM_K][HYDRO_INTERNAL_MLKEM_N],
                                int row, bool transposed)
{
    int j;

    hydro_internal_mlkem_zero(acc);
    for (j = 0; j < HYDRO_INTERNAL_MLKEM_K; j++) {
        /* In FIPS 203, the column comes first. */
        hydro_internal_mlkem_sample_uniform(tmp, rho, transposed ? row : j, transposed ? j : row);
        hydro_internal_mlkem_mul_acc(acc, tmp, vec[j]);
    }
}

/* There is no secret key to return: `d` is enough to compute it again. */
static void
hydro_internal_mlkem_keygen(uint8_t ek[HYDRO_INTERNAL_MLKEM_EKBYTES], const uint8_t d[32])
{
    uint16_t s[HYDRO_INTERNAL_MLKEM_K][HYDRO_INTERNAL_MLKEM_N];
    uint16_t acc[HYDRO_INTERNAL_MLKEM_N];
    uint16_t tmp[HYDRO_INTERNAL_MLKEM_N];
    uint8_t  seeds[64];
    int      i, j;

    hydro_internal_mlkem_expand_d(seeds, d);
    for (i = 0; i < HYDRO_INTERNAL_MLKEM_K; i++) {
        hydro_internal_mlkem_sample_noise(s[i], &seeds[32], i);
        hydro_internal_mlkem_ntt(s[i]);
    }
    for (i = 0; i < HYDRO_INTERNAL_MLKEM_K; i++) {
        hydro_internal_mlkem_matrix_row(acc, tmp, seeds, s, i, false);
        hydro_internal_mlkem_sample_noise(tmp, &seeds[32], HYDRO_INTERNAL_MLKEM_K + i);
        hydro_internal_mlkem_ntt(tmp);
        for (j = 0; j < HYDRO_INTERNAL_MLKEM_N; j++) {
            /* 1353 = 2^32 mod q */
            acc[j] = (uint16_t) (hydro_internal_mlkem_mont((uint32_t) acc[j] * 1353U) + tmp[j]);
        }
        hydro_internal_mlkem_encode12(&ek[i * HYDRO_INTERNAL_MLKEM_POLYBYTES], acc);
    }
    hydro_internal_memcpy(&ek[HYDRO_INTERNAL_MLKEM_K * HYDRO_INTERNAL_MLKEM_POLYBYTES], seeds, 32);

    HYDRO_INTERNAL_WIPE_OBJECT(&s);
    HYDRO_INTERNAL_WIPE_OBJECT(&acc);
    HYDRO_INTERNAL_WIPE_OBJECT(&tmp);
    hydro_internal_wipe(seeds, sizeof seeds);
}

/* The modulus check of FIPS 203. */
static HYDRO_INTERNAL_NOINLINE uint32_t
hydro_internal_mlkem_ek_ok(const uint8_t ek[HYDRO_INTERNAL_MLKEM_EKBYTES])
{
    uint16_t p[HYDRO_INTERNAL_MLKEM_N];
    uint32_t ok = 1U;
    int      i;

    for (i = 0; i < HYDRO_INTERNAL_MLKEM_K; i++) {
        ok &= hydro_internal_mlkem_decode12(p, &ek[i * HYDRO_INTERNAL_MLKEM_POLYBYTES]);
    }
    return ok;
}

/*
 * Writes a part of the ciphertext, or compares it. The first parts are u, and the last one is v.
 * Not inlined, so that `part` only takes stack space when it's needed.
 */
static HYDRO_INTERNAL_NOINLINE uint32_t
hydro_internal_mlkem_output(uint8_t *_Nullable
                            __counted_by_or_null(HYDRO_INTERNAL_MLKEM_CTBYTES) ct,
                            const uint8_t *_Nullable
                            __counted_by_or_null(HYDRO_INTERNAL_MLKEM_CTBYTES) expected,
                            int index, const uint16_t p[HYDRO_INTERNAL_MLKEM_N])
{
    const size_t offset = (size_t) index * HYDRO_INTERNAL_MLKEM_UBYTES;
    uint8_t      part[HYDRO_INTERNAL_MLKEM_UBYTES];
    size_t       len = HYDRO_INTERNAL_MLKEM_UBYTES;
    int          i;

    if (index < HYDRO_INTERNAL_MLKEM_K) {
        hydro_internal_mlkem_encode_u(part, p);
    } else {
        len = HYDRO_INTERNAL_MLKEM_VBYTES;
        for (i = 0; i < HYDRO_INTERNAL_MLKEM_VBYTES; i++) {
            part[i] = (uint8_t) (hydro_internal_mlkem_compress(p[2 * i], 4) |
                                 (hydro_internal_mlkem_compress(p[2 * i + 1], 4) << 4));
        }
    }
    if (ct != NULL) {
        hydro_internal_memcpy(&ct[offset], part, len);
    }
    return expected != NULL ? hydro_internal_ct_equal(&expected[offset], part, len) : 1U;
}

/*
 * Writes the ciphertext to `ct`, or compares it with `expected`. The other one must be NULL.
 * Returns 0 if they are different, 1 otherwise.
 * Comparing small parts avoids having a second ciphertext on the stack.
 */
static HYDRO_INTERNAL_NOINLINE uint32_t
hydro_internal_mlkem_encrypt(uint8_t *_Nullable
                             __counted_by_or_null(HYDRO_INTERNAL_MLKEM_CTBYTES) ct,
                             const uint8_t *_Nullable
                             __counted_by_or_null(HYDRO_INTERNAL_MLKEM_CTBYTES) expected,
                             const uint8_t ek[HYDRO_INTERNAL_MLKEM_EKBYTES], const uint8_t m[32],
                             const uint8_t coins[32])
{
    uint16_t       r[HYDRO_INTERNAL_MLKEM_K][HYDRO_INTERNAL_MLKEM_N];
    uint16_t       acc[HYDRO_INTERNAL_MLKEM_N];
    uint16_t       tmp[HYDRO_INTERNAL_MLKEM_N];
    const uint8_t *rho = &ek[HYDRO_INTERNAL_MLKEM_K * HYDRO_INTERNAL_MLKEM_POLYBYTES];
    const uint32_t zero = hydro_internal_optblocker;
    const uint32_t one  = 1U ^ zero;
    uint32_t       bits;
    uint32_t       ok = 1U;
    int            i;

    for (i = 0; i < HYDRO_INTERNAL_MLKEM_K; i++) {
        hydro_internal_mlkem_sample_noise(r[i], coins, i);
        hydro_internal_mlkem_ntt(r[i]);
    }
    for (i = 0; i < HYDRO_INTERNAL_MLKEM_K; i++) {
        hydro_internal_mlkem_matrix_row(acc, tmp, rho, r, i, true);
        hydro_internal_mlkem_invntt(acc);
        hydro_internal_mlkem_add_noise(acc, tmp, coins, HYDRO_INTERNAL_MLKEM_K + i);
        ok &= hydro_internal_mlkem_output(ct, expected, i, acc);
    }

    hydro_internal_mlkem_zero(acc);
    for (i = 0; i < HYDRO_INTERNAL_MLKEM_K; i++) {
        (void) hydro_internal_mlkem_decode12(tmp, &ek[i * HYDRO_INTERNAL_MLKEM_POLYBYTES]);
        hydro_internal_mlkem_reduce_all(tmp);
        hydro_internal_mlkem_mul_acc(acc, tmp, r[i]);
    }
    hydro_internal_mlkem_invntt(acc);
    hydro_internal_mlkem_add_noise(acc, tmp, coins, 2 * HYDRO_INTERNAL_MLKEM_K);
    for (i = 0; i < HYDRO_INTERNAL_MLKEM_N; i++) {
        bits   = ((m[i / 8] ^ zero) >> (i % 8)) & one;
        acc[i] = (uint16_t) (acc[i] + (((uint32_t) 0U - bits) & (HYDRO_INTERNAL_MLKEM_Q / 2 + 1)));
    }
    ok &= hydro_internal_mlkem_output(ct, expected, HYDRO_INTERNAL_MLKEM_K, acc);

    HYDRO_INTERNAL_WIPE_OBJECT(&r);
    HYDRO_INTERNAL_WIPE_OBJECT(&acc);
    HYDRO_INTERNAL_WIPE_OBJECT(&tmp);

    return ok;
}

static HYDRO_INTERNAL_NOINLINE void
hydro_internal_mlkem_decrypt(uint8_t m[32], const uint8_t ct[HYDRO_INTERNAL_MLKEM_CTBYTES],
                             const uint8_t sigma[32])
{
    const uint8_t *v = &ct[HYDRO_INTERNAL_MLKEM_K * HYDRO_INTERNAL_MLKEM_UBYTES];
    uint16_t       acc[HYDRO_INTERNAL_MLKEM_N];
    uint16_t       s[HYDRO_INTERNAL_MLKEM_N];
    uint16_t       u[HYDRO_INTERNAL_MLKEM_N];
    uint32_t       x;
    int            i;

    hydro_internal_mlkem_zero(acc);
    for (i = 0; i < HYDRO_INTERNAL_MLKEM_K; i++) {
        hydro_internal_mlkem_sample_noise(s, sigma, i);
        hydro_internal_mlkem_ntt(s);
        hydro_internal_mlkem_decode_u(u, &ct[i * HYDRO_INTERNAL_MLKEM_UBYTES]);
        hydro_internal_mlkem_ntt(u);
        hydro_internal_mlkem_mul_acc(acc, s, u);
    }
    hydro_internal_mlkem_invntt(acc);

    hydro_internal_memset(m, 0, 32);
    for (i = 0; i < HYDRO_INTERNAL_MLKEM_N; i++) {
        x = ((uint32_t) (v[i / 2] >> (4 * (i % 2))) & 15U) * HYDRO_INTERNAL_MLKEM_Q;
        x = ((x + 8U) >> 4) + 2 * HYDRO_INTERNAL_MLKEM_Q - acc[i];
        m[i / 8] = (uint8_t) (m[i / 8] | (hydro_internal_mlkem_compress(x, 1) << (i % 8)));
    }
    HYDRO_INTERNAL_WIPE_OBJECT(&acc);
    HYDRO_INTERNAL_WIPE_OBJECT(&s);
}

static void
hydro_internal_mlkem_encaps(uint8_t       ct[HYDRO_INTERNAL_MLKEM_CTBYTES],
                            uint8_t       ss[HYDRO_INTERNAL_MLKEM_SSBYTES],
                            const uint8_t ek[HYDRO_INTERNAL_MLKEM_EKBYTES], const uint8_t m[32])
{
    uint8_t k_coins[64];

    hydro_internal_mlkem_expand_m(k_coins, m, ek);
    (void) hydro_internal_mlkem_encrypt(ct, NULL, ek, m, &k_coins[32]);
    hydro_internal_memcpy(ss, k_coins, HYDRO_INTERNAL_MLKEM_SSBYTES);
    hydro_internal_wipe(k_coins, sizeof k_coins);
}

/*
 * `dz` has the seeds d and z of the secret key.
 * If the ciphertext is not valid, the shared secret only depends on z and on the ciphertext.
 */
static void
hydro_internal_mlkem_decaps(uint8_t       ss[HYDRO_INTERNAL_MLKEM_SSBYTES],
                            const uint8_t ct[HYDRO_INTERNAL_MLKEM_CTBYTES],
                            const uint8_t ek[HYDRO_INTERNAL_MLKEM_EKBYTES], const uint8_t dz[64])
{
    uint8_t  seeds[64];
    uint8_t  m[32];
    uint8_t  k_coins[64];
    uint32_t ok;

    hydro_internal_mlkem_expand_d(seeds, dz);
    hydro_internal_mlkem_decrypt(m, ct, &seeds[32]);
    hydro_internal_mlkem_expand_m(k_coins, m, ek);
    ok = hydro_internal_mlkem_encrypt(NULL, ct, ek, m, &k_coins[32]);
    hydro_internal_mlkem_j(ss, &dz[32], ct);
    hydro_internal_ct_copy(ss, k_coins, HYDRO_INTERNAL_MLKEM_SSBYTES,
                           hydro_internal_ct_nonzero_mask(ok, hydro_internal_optblocker));
    hydro_internal_wipe(seeds, sizeof seeds);
    hydro_internal_wipe(m, sizeof m);
    hydro_internal_wipe(k_coins, sizeof k_coins);
}

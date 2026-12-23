#ifndef std_primitives_H
#define std_primitives_H

/*
 * SHA-3, SHAKE, SHA-256 and AES-128, for the test vectors of the original schemes.
 * This is only for tests: it's not constant time.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The rate, and the padding that follows the input. */
#define STD_SHAKE128 168, 0x1f
#define STD_SHAKE256 136, 0x1f
#define STD_SHA3_256 136, 0x06
#define STD_SHA3_512 72, 0x06

typedef struct std_sponge {
    uint64_t state[25];
    size_t   rate;
    size_t   pos;
    uint8_t  padding; /* 0 after the first output */
} std_sponge;

typedef struct std_aes128 {
    uint32_t round_keys[44];
} std_aes128;

static uint64_t
std_rotl64(uint64_t x, unsigned int n)
{
    return (x << n) | (x >> (64 - n));
}

static uint32_t
std_rotr32(uint32_t x, unsigned int n)
{
    return (x >> n) | (x << (32 - n));
}

static uint32_t
std_load32_be(const uint8_t *in)
{
    return ((uint32_t) in[0] << 24) | ((uint32_t) in[1] << 16) | ((uint32_t) in[2] << 8) |
           (uint32_t) in[3];
}

static void
std_store32_be(uint8_t *out, uint32_t x)
{
    out[0] = (uint8_t) (x >> 24);
    out[1] = (uint8_t) (x >> 16);
    out[2] = (uint8_t) (x >> 8);
    out[3] = (uint8_t) x;
}

static void
std_keccakf1600(uint64_t state[25])
{
    static const uint64_t round_constants[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
    };
    static const uint8_t rotations[24]  = { 1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
                                            27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44 };
    static const uint8_t lane_order[24] = { 10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
                                            15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1 };
    uint64_t             parity[5];
    uint64_t             moving, displaced;
    size_t               round, i, x, y;

    for (round = 0; round < 24; round++) {
        for (x = 0; x < 5; x++) {
            parity[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for (i = 0; i < 25; i++) {
            state[i] ^= parity[(i + 4) % 5] ^ std_rotl64(parity[(i + 1) % 5], 1);
        }
        moving = state[1];
        for (i = 0; i < 24; i++) {
            displaced            = state[lane_order[i]];
            state[lane_order[i]] = std_rotl64(moving, rotations[i]);
            moving               = displaced;
        }
        for (y = 0; y < 25; y += 5) {
            for (x = 0; x < 5; x++) {
                parity[x] = state[y + x];
            }
            for (x = 0; x < 5; x++) {
                state[y + x] ^= ~parity[(x + 1) % 5] & parity[(x + 2) % 5];
            }
        }
        state[0] ^= round_constants[round];
    }
}

static void
std_sponge_init(std_sponge *ctx, size_t rate, uint8_t padding)
{
    memset(ctx, 0, sizeof *ctx);
    ctx->rate    = rate;
    ctx->padding = padding;
}

static void
std_sponge_absorb(std_sponge *ctx, const uint8_t *in, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) {
        ctx->state[ctx->pos / 8] ^= (uint64_t) in[i] << (8 * (ctx->pos % 8));
        if (++ctx->pos == ctx->rate) {
            std_keccakf1600(ctx->state);
            ctx->pos = 0;
        }
    }
}

static void
std_sponge_squeeze(std_sponge *ctx, uint8_t *out, size_t len)
{
    size_t i;

    if (ctx->padding != 0) {
        ctx->state[ctx->pos / 8] ^= (uint64_t) ctx->padding << (8 * (ctx->pos % 8));
        ctx->state[ctx->rate / 8 - 1] ^= (uint64_t) 0x80 << 56;
        ctx->pos     = ctx->rate;
        ctx->padding = 0;
    }
    for (i = 0; i < len; i++) {
        if (ctx->pos == ctx->rate) {
            std_keccakf1600(ctx->state);
            ctx->pos = 0;
        }
        out[i] = (uint8_t) (ctx->state[ctx->pos / 8] >> (8 * (ctx->pos % 8)));
        ctx->pos++;
    }
}

static void
std_hash(uint8_t *out, size_t out_len, size_t rate, uint8_t padding, const uint8_t *a, size_t a_len,
         const uint8_t *b, size_t b_len)
{
    std_sponge ctx;

    std_sponge_init(&ctx, rate, padding);
    std_sponge_absorb(&ctx, a, a_len);
    std_sponge_absorb(&ctx, b, b_len);
    std_sponge_squeeze(&ctx, out, out_len);
}

static void
std_sha256_compress(uint32_t state[8], const uint8_t block[64])
{
    static const uint32_t round_constants[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U,
        0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU,
        0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU,
        0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
        0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
        0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U,
        0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U,
        0xc67178f2U
    };
    uint32_t w[64];
    uint32_t s[8];
    uint32_t s0, s1, t1, t2;
    size_t   i;

    for (i = 0; i < 16; i++) {
        w[i] = std_load32_be(&block[4 * i]);
    }
    for (i = 16; i < 64; i++) {
        s0   = std_rotr32(w[i - 15], 7) ^ std_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        s1   = std_rotr32(w[i - 2], 17) ^ std_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    memcpy(s, state, sizeof s);
    for (i = 0; i < 64; i++) {
        s1 = std_rotr32(s[4], 6) ^ std_rotr32(s[4], 11) ^ std_rotr32(s[4], 25);
        t1 = s[7] + s1 + ((s[4] & s[5]) ^ (~s[4] & s[6])) + round_constants[i] + w[i];
        s0 = std_rotr32(s[0], 2) ^ std_rotr32(s[0], 13) ^ std_rotr32(s[0], 22);
        t2 = s0 + ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));

        s[7] = s[6];
        s[6] = s[5];
        s[5] = s[4];
        s[4] = s[3] + t1;
        s[3] = s[2];
        s[2] = s[1];
        s[1] = s[0];
        s[0] = t1 + t2;
    }
    for (i = 0; i < 8; i++) {
        state[i] += s[i];
    }
}

static void
std_sha256(uint8_t out[32], const uint8_t *in, size_t len)
{
    uint32_t state[8]  = { 0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
                           0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U };
    uint8_t  last[128] = { 0 };
    size_t   last_len  = len % 64 < 56 ? 64 : 128;
    size_t   pos;
    size_t   i;

    for (pos = 0; len - pos >= 64; pos += 64) {
        std_sha256_compress(state, &in[pos]);
    }
    memcpy(last, &in[pos], len - pos);
    last[len - pos] = 0x80;
    std_store32_be(&last[last_len - 4], (uint32_t) len * 8);
    for (pos = 0; pos < last_len; pos += 64) {
        std_sha256_compress(state, &last[pos]);
    }
    for (i = 0; i < 8; i++) {
        std_store32_be(&out[4 * i], state[i]);
    }
}

static uint32_t
std_aes_sbox(uint32_t x)
{
    static const uint8_t sbox[256] = {
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab,
        0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4,
        0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71,
        0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
        0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6,
        0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb,
        0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45,
        0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
        0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44,
        0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a,
        0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49,
        0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
        0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, 0xba, 0x78, 0x25,
        0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e,
        0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1,
        0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb,
        0x16
    };

    return sbox[x & 0xff];
}

static uint32_t
std_aes_sub_shift(uint32_t c0, uint32_t c1, uint32_t c2, uint32_t c3)
{
    return (std_aes_sbox(c0 >> 24) << 24) | (std_aes_sbox(c1 >> 16) << 16) |
           (std_aes_sbox(c2 >> 8) << 8) | std_aes_sbox(c3);
}

static uint32_t
std_aes_mix_column(uint32_t c)
{
    const uint32_t doubled = ((c & 0x7f7f7f7fU) << 1) ^ (((c >> 7) & 0x01010101U) * 0x1b);

    return doubled ^ std_rotr32(doubled ^ c, 24) ^ std_rotr32(c, 16) ^ std_rotr32(c, 8);
}

static void
std_aes128_init(std_aes128 *ctx, const uint8_t key[16])
{
    uint32_t *rk   = ctx->round_keys;
    uint32_t  rcon = 1;
    uint32_t  t;
    size_t    i;

    for (i = 0; i < 4; i++) {
        rk[i] = std_load32_be(&key[4 * i]);
    }
    for (; i < 44; i++) {
        t = rk[i - 1];
        if (i % 4 == 0) {
            t    = std_rotr32(t, 24);
            t    = std_aes_sub_shift(t, t, t, t) ^ (rcon << 24);
            rcon = (rcon << 1) ^ ((rcon >> 7) * 0x11b);
        }
        rk[i] = rk[i - 4] ^ t;
    }
}

static void
std_aes128_encrypt(const std_aes128 *ctx, uint8_t out[16], const uint8_t in[16])
{
    const uint32_t *rk = ctx->round_keys;
    uint32_t        c[4], t[4];
    size_t          round, i;

    for (i = 0; i < 4; i++) {
        c[i] = std_load32_be(&in[4 * i]) ^ rk[i];
    }
    for (round = 1; round <= 10; round++) {
        rk += 4;
        for (i = 0; i < 4; i++) {
            t[i] = std_aes_sub_shift(c[i], c[(i + 1) % 4], c[(i + 2) % 4], c[(i + 3) % 4]);
        }
        for (i = 0; i < 4; i++) {
            c[i] = (round < 10 ? std_aes_mix_column(t[i]) : t[i]) ^ rk[i];
        }
    }
    for (i = 0; i < 4; i++) {
        std_store32_be(&out[4 * i], c[i]);
    }
}

#endif

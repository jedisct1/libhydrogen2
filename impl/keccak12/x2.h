/*
 * Two states at once, with sse2.h, neon.h or wasm_simd128.h.
 * These files also have to define:
 *
 *   SET1(a), SET(a, b)     both lanes set to a, lanes set to a and b
 *   GET0(v)                the first lane
 *   LOW(v, w), HIGH(v, w)  the first lanes of v and w, the second lanes of v and w
 */

#ifndef HYDRO_INTERNAL_X2_XOR5
#    define HYDRO_INTERNAL_X2_UNSAFE
#    define HYDRO_INTERNAL_X2_XOR5(A, B, C, D, E)                                               \
        HYDRO_INTERNAL_X2_XOR(HYDRO_INTERNAL_X2_XOR(HYDRO_INTERNAL_X2_XOR(A, B),                \
                                                    HYDRO_INTERNAL_X2_XOR(C, D)), E)
#    define HYDRO_INTERNAL_X2_THETA(A, B)  HYDRO_INTERNAL_X2_XOR(A, HYDRO_INTERNAL_X2_ROTL(B, 1))
#    define HYDRO_INTERNAL_X2_RHO(A, B, N) HYDRO_INTERNAL_X2_ROTL(HYDRO_INTERNAL_X2_XOR(A, B), N)
#    define HYDRO_INTERNAL_X2_CHI(A, B, C) HYDRO_INTERNAL_X2_XOR(A, HYDRO_INTERNAL_X2_ANDNOT(C, B))
#    define HYDRO_INTERNAL_X2_IOTA(A, RC)  HYDRO_INTERNAL_X2_XOR(A, HYDRO_INTERNAL_X2_SET1(RC))
#endif

HYDRO_INTERNAL_ALWAYS_INLINE HYDRO_INTERNAL_X2_V
hydro_internal_load_x2(const uint8_t p[16])
{
    HYDRO_INTERNAL_X2_V v;

    __builtin_memcpy(&v, p, sizeof v);

    return v;
}

HYDRO_INTERNAL_ALWAYS_INLINE void
hydro_internal_store_x2(uint8_t p[16], HYDRO_INTERNAL_X2_V v)
{
    __builtin_memcpy(p, &v, sizeof v);
}

HYDRO_INTERNAL_X2_UNSAFE HYDRO_INTERNAL_ALWAYS_INLINE void
hydro_internal_keccak12_x2(HYDRO_INTERNAL_X2_V st[25])
{
    HYDRO_INTERNAL_X2_V tmp[25];
    int                 i;

    for (i = 0; i < HYDRO_INTERNAL_KECCAK_ROUNDS; i += 2) {
        HYDRO_INTERNAL_KECCAK_ROUND(HYDRO_INTERNAL_X2, tmp, st, hydro_internal_keccak_rc[i]);
        HYDRO_INTERNAL_KECCAK_ROUND(HYDRO_INTERNAL_X2, st, tmp, hydro_internal_keccak_rc[i + 1]);
    }
}

static void
hydro_internal_absorb_chunks_x2(uint64_t inner[9], uint8_t cvs[2 * HYDRO_INTERNAL_CVBYTES],
                                const uint64_t start[9],
                                const uint8_t  in[2 * HYDRO_INTERNAL_CHUNKBYTES], uint64_t first,
                                uint64_t middle, uint64_t last)
{
    HYDRO_INTERNAL_X2_V st[25];
    HYDRO_INTERNAL_X2_V a, b;
    size_t              offset;
    int                 i;

    for (i = 0; i < 9; i++) {
        st[16 + i] = HYDRO_INTERNAL_X2_SET1(start[i]);
    }
    for (offset = 0; offset < HYDRO_INTERNAL_CHUNKBYTES; offset += HYDRO_INTERNAL_BLOCKBYTES) {
        for (i = 0; i < 16; i += 2) {
            a         = hydro_internal_load_x2(&in[offset + 8 * (size_t) i]);
            b         = hydro_internal_load_x2(&in[HYDRO_INTERNAL_CHUNKBYTES + offset +
                                                   8 * (size_t) i]);
            st[i]     = HYDRO_INTERNAL_X2_LOW(a, b);
            st[i + 1] = HYDRO_INTERNAL_X2_HIGH(a, b);
        }
        if (offset + HYDRO_INTERNAL_BLOCKBYTES < HYDRO_INTERNAL_CHUNKBYTES) {
            st[16] = HYDRO_INTERNAL_X2_IOTA(st[16], middle);
        } else {
            st[16] = HYDRO_INTERNAL_X2_XOR(st[16], HYDRO_INTERNAL_X2_SET(first, last));
        }
        hydro_internal_keccak12_x2(st);
    }
    for (i = 0; i < 9; i++) {
        inner[i] = HYDRO_INTERNAL_X2_GET0(st[16 + i]);
    }
    for (i = 0; i < 8; i += 2) {
        hydro_internal_store_x2(&cvs[8 * i], HYDRO_INTERNAL_X2_LOW(st[i], st[i + 1]));
        hydro_internal_store_x2(&cvs[HYDRO_INTERNAL_CVBYTES + 8 * i],
                                HYDRO_INTERNAL_X2_HIGH(st[i], st[i + 1]));
    }
    HYDRO_INTERNAL_WIPE_OBJECT(&st);
}

static void
hydro_internal_xor_blocks_x2(uint8_t buf[2 * HYDRO_INTERNAL_BLOCKBYTES], const uint64_t inner[9],
                             uint64_t index)
{
    HYDRO_INTERNAL_X2_V st[25];
    HYDRO_INTERNAL_X2_V a, b;
    uint8_t            *p;
    uint8_t            *q;
    int                 i;

    st[0] = HYDRO_INTERNAL_X2_SET(index, index + 1);
    for (i = 1; i < 16; i++) {
        st[i] = HYDRO_INTERNAL_X2_SET1(0);
    }
    for (i = 0; i < 9; i++) {
        st[16 + i] = HYDRO_INTERNAL_X2_SET1(inner[i]);
    }
    hydro_internal_keccak12_x2(st);
    for (i = 0; i < 16; i += 2) {
        p = &buf[8 * i];
        q = &buf[HYDRO_INTERNAL_BLOCKBYTES + 8 * i];
        a = HYDRO_INTERNAL_X2_LOW(st[i], st[i + 1]);
        b = HYDRO_INTERNAL_X2_HIGH(st[i], st[i + 1]);
        hydro_internal_store_x2(p, HYDRO_INTERNAL_X2_XOR(hydro_internal_load_x2(p), a));
        hydro_internal_store_x2(q, HYDRO_INTERNAL_X2_XOR(hydro_internal_load_x2(q), b));
    }
    HYDRO_INTERNAL_WIPE_OBJECT(&st);
}

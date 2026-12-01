#define HYDRO_INTERNAL_AVX512 __attribute__((target("avx512f")))

#define HYDRO_INTERNAL_X8_V                __m512i
#define HYDRO_INTERNAL_X8_XOR(A, B)        _mm512_xor_si512(A, B)
#define HYDRO_INTERNAL_X8_XOR3(A, B, C)    _mm512_ternarylogic_epi64(A, B, C, 0x96)
#define HYDRO_INTERNAL_X8_XOR5(A, B, C, D, E) \
    HYDRO_INTERNAL_X8_XOR3(HYDRO_INTERNAL_X8_XOR3(A, B, C), D, E)
#define HYDRO_INTERNAL_X8_THETA(A, B)  HYDRO_INTERNAL_X8_XOR(A, _mm512_rol_epi64(B, 1))
#define HYDRO_INTERNAL_X8_RHO(A, B, N) _mm512_rol_epi64(HYDRO_INTERNAL_X8_XOR(A, B), N)
#define HYDRO_INTERNAL_X8_CHI(A, B, C) _mm512_ternarylogic_epi64(A, B, C, 0xd2)
#define HYDRO_INTERNAL_X8_IOTA(A, RC)  HYDRO_INTERNAL_X8_XOR(A, HYDRO_INTERNAL_X8_SET1(RC))
#define HYDRO_INTERNAL_X8_SET1(A)      _mm512_set1_epi64((long long) (A))

__unsafe HYDRO_INTERNAL_AVX512 HYDRO_INTERNAL_ALWAYS_INLINE void
hydro_internal_keccak12_x8(__m512i st[25])
{
    __m512i tmp[25];
    int     i;

    for (i = 0; i < HYDRO_INTERNAL_KECCAK_ROUNDS; i += 2) {
        HYDRO_INTERNAL_KECCAK_ROUND(HYDRO_INTERNAL_X8, tmp, st, hydro_internal_keccak_rc[i]);
        HYDRO_INTERNAL_KECCAK_ROUND(HYDRO_INTERNAL_X8, st, tmp, hydro_internal_keccak_rc[i + 1]);
    }
}

__unsafe HYDRO_INTERNAL_AVX512 HYDRO_INTERNAL_ALWAYS_INLINE void
hydro_internal_transpose_x8(__m512i v[8])
{
    const __m512i t0 = _mm512_unpacklo_epi64(v[0], v[1]);
    const __m512i t1 = _mm512_unpackhi_epi64(v[0], v[1]);
    const __m512i t2 = _mm512_unpacklo_epi64(v[2], v[3]);
    const __m512i t3 = _mm512_unpackhi_epi64(v[2], v[3]);
    const __m512i t4 = _mm512_unpacklo_epi64(v[4], v[5]);
    const __m512i t5 = _mm512_unpackhi_epi64(v[4], v[5]);
    const __m512i t6 = _mm512_unpacklo_epi64(v[6], v[7]);
    const __m512i t7 = _mm512_unpackhi_epi64(v[6], v[7]);
    const __m512i u0 = _mm512_shuffle_i64x2(t0, t2, 0x88);
    const __m512i u1 = _mm512_shuffle_i64x2(t0, t2, 0xdd);
    const __m512i u2 = _mm512_shuffle_i64x2(t1, t3, 0x88);
    const __m512i u3 = _mm512_shuffle_i64x2(t1, t3, 0xdd);
    const __m512i u4 = _mm512_shuffle_i64x2(t4, t6, 0x88);
    const __m512i u5 = _mm512_shuffle_i64x2(t4, t6, 0xdd);
    const __m512i u6 = _mm512_shuffle_i64x2(t5, t7, 0x88);
    const __m512i u7 = _mm512_shuffle_i64x2(t5, t7, 0xdd);

    v[0] = _mm512_shuffle_i64x2(u0, u4, 0x88);
    v[1] = _mm512_shuffle_i64x2(u2, u6, 0x88);
    v[2] = _mm512_shuffle_i64x2(u1, u5, 0x88);
    v[3] = _mm512_shuffle_i64x2(u3, u7, 0x88);
    v[4] = _mm512_shuffle_i64x2(u0, u4, 0xdd);
    v[5] = _mm512_shuffle_i64x2(u2, u6, 0xdd);
    v[6] = _mm512_shuffle_i64x2(u1, u5, 0xdd);
    v[7] = _mm512_shuffle_i64x2(u3, u7, 0xdd);
}

__unsafe HYDRO_INTERNAL_AVX512 static void
hydro_internal_absorb_chunks_x8(uint64_t inner[9], uint8_t cvs[8 * HYDRO_INTERNAL_CVBYTES],
                                const uint64_t start[9],
                                const uint8_t *__counted_by(count * HYDRO_INTERNAL_CHUNKBYTES) in,
                                size_t count, uint64_t first, uint64_t middle, uint64_t last)
{
    const long long f = (long long) first;
    const long long l = (long long) last;
    __m512i         st[25];
    size_t          offset;
    size_t          chunk;
    int             i, j;

    for (i = 0; i < 9; i++) {
        st[16 + i] = HYDRO_INTERNAL_X8_SET1(start[i]);
    }
    for (offset = 0; offset < HYDRO_INTERNAL_CHUNKBYTES; offset += HYDRO_INTERNAL_BLOCKBYTES) {
        for (i = 0; i < 16; i += 8) {
            for (j = 0; j < 8; j++) {
                chunk     = (size_t) j < count ? (size_t) j * HYDRO_INTERNAL_CHUNKBYTES : 0;
                st[i + j] = _mm512_loadu_si512(
                    (const void *) &in[chunk + offset + 8 * (size_t) i]);
            }
            hydro_internal_transpose_x8(&st[i]);
        }
        if (offset + HYDRO_INTERNAL_BLOCKBYTES < HYDRO_INTERNAL_CHUNKBYTES) {
            st[16] = HYDRO_INTERNAL_X8_IOTA(st[16], middle);
        } else {
            st[16] = HYDRO_INTERNAL_X8_XOR(st[16], _mm512_setr_epi64(f, l, l, l, l, l, l, l));
        }
        hydro_internal_keccak12_x8(st);
    }
    for (i = 0; i < 9; i++) {
        inner[i] = (uint64_t) _mm_cvtsi128_si64(_mm512_castsi512_si128(st[16 + i]));
    }
    hydro_internal_transpose_x8(st);
    for (j = 0; j < 8; j++) {
        _mm512_storeu_si512((void *) &cvs[j * HYDRO_INTERNAL_CVBYTES], st[j]);
    }
    HYDRO_INTERNAL_WIPE_OBJECT(&st);
}

__unsafe HYDRO_INTERNAL_AVX512 static void
hydro_internal_xor_blocks_x8(uint8_t buf[8 * HYDRO_INTERNAL_BLOCKBYTES], const uint64_t inner[9],
                             uint64_t index)
{
    __m512i st[25];
    void   *p;
    int     i, j;

    st[0] = _mm512_add_epi64(HYDRO_INTERNAL_X8_SET1(index),
                             _mm512_setr_epi64(0, 1, 2, 3, 4, 5, 6, 7));
    for (i = 1; i < 16; i++) {
        st[i] = _mm512_setzero_si512();
    }
    for (i = 0; i < 9; i++) {
        st[16 + i] = HYDRO_INTERNAL_X8_SET1(inner[i]);
    }
    hydro_internal_keccak12_x8(st);
    for (i = 0; i < 16; i += 8) {
        hydro_internal_transpose_x8(&st[i]);
        for (j = 0; j < 8; j++) {
            p = &buf[j * HYDRO_INTERNAL_BLOCKBYTES + 8 * i];
            _mm512_storeu_si512(p, HYDRO_INTERNAL_X8_XOR(_mm512_loadu_si512(p), st[i + j]));
        }
    }
    HYDRO_INTERNAL_WIPE_OBJECT(&st);
}

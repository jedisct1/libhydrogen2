#define HYDRO_INTERNAL_AVX2 __attribute__((target("avx2")))

#define HYDRO_INTERNAL_X4_V         __m256i
#define HYDRO_INTERNAL_X4_XOR(A, B) _mm256_xor_si256(A, B)
#define HYDRO_INTERNAL_X4_ROTL(A, N) \
    _mm256_or_si256(_mm256_slli_epi64(A, N), _mm256_srli_epi64(A, 64 - (N)))
#define HYDRO_INTERNAL_X4_XOR5(A, B, C, D, E)                                           \
    HYDRO_INTERNAL_X4_XOR(HYDRO_INTERNAL_X4_XOR(HYDRO_INTERNAL_X4_XOR(A, B),            \
                                                HYDRO_INTERNAL_X4_XOR(C, D)), E)
#define HYDRO_INTERNAL_X4_THETA(A, B)  HYDRO_INTERNAL_X4_XOR(A, HYDRO_INTERNAL_X4_ROTL(B, 1))
#define HYDRO_INTERNAL_X4_RHO(A, B, N) HYDRO_INTERNAL_X4_ROTL(HYDRO_INTERNAL_X4_XOR(A, B), N)
#define HYDRO_INTERNAL_X4_CHI(A, B, C) HYDRO_INTERNAL_X4_XOR(A, _mm256_andnot_si256(B, C))
#define HYDRO_INTERNAL_X4_IOTA(A, RC)  HYDRO_INTERNAL_X4_XOR(A, HYDRO_INTERNAL_X4_SET1(RC))
#define HYDRO_INTERNAL_X4_SET1(A)      _mm256_set1_epi64x((long long) (A))

__unsafe HYDRO_INTERNAL_AVX2 HYDRO_INTERNAL_ALWAYS_INLINE void
hydro_internal_keccak12_x4(__m256i st[25])
{
    __m256i tmp[25];
    int     i;

    for (i = 0; i < HYDRO_INTERNAL_KECCAK_ROUNDS; i += 2) {
        HYDRO_INTERNAL_KECCAK_ROUND(HYDRO_INTERNAL_X4, tmp, st, hydro_internal_keccak_rc[i]);
        HYDRO_INTERNAL_KECCAK_ROUND(HYDRO_INTERNAL_X4, st, tmp, hydro_internal_keccak_rc[i + 1]);
    }
}

__unsafe HYDRO_INTERNAL_AVX2 HYDRO_INTERNAL_ALWAYS_INLINE void
hydro_internal_transpose_x4(__m256i v[4])
{
    const __m256i t0 = _mm256_unpacklo_epi64(v[0], v[1]);
    const __m256i t1 = _mm256_unpackhi_epi64(v[0], v[1]);
    const __m256i t2 = _mm256_unpacklo_epi64(v[2], v[3]);
    const __m256i t3 = _mm256_unpackhi_epi64(v[2], v[3]);

    v[0] = _mm256_permute2x128_si256(t0, t2, 0x20);
    v[1] = _mm256_permute2x128_si256(t1, t3, 0x20);
    v[2] = _mm256_permute2x128_si256(t0, t2, 0x31);
    v[3] = _mm256_permute2x128_si256(t1, t3, 0x31);
}

__unsafe HYDRO_INTERNAL_AVX2 static void
hydro_internal_absorb_chunks_x4(uint64_t inner[9], uint8_t cvs[4 * HYDRO_INTERNAL_CVBYTES],
                                const uint64_t start[9],
                                const uint8_t *__counted_by(count * HYDRO_INTERNAL_CHUNKBYTES) in,
                                size_t count, uint64_t first, uint64_t middle, uint64_t last)
{
    __m256i st[25];
    size_t  offset;
    size_t  chunk;
    int     i, j;

    for (i = 0; i < 9; i++) {
        st[16 + i] = HYDRO_INTERNAL_X4_SET1(start[i]);
    }
    for (offset = 0; offset < HYDRO_INTERNAL_CHUNKBYTES; offset += HYDRO_INTERNAL_BLOCKBYTES) {
        for (i = 0; i < 16; i += 4) {
            for (j = 0; j < 4; j++) {
                chunk     = (size_t) j < count ? (size_t) j * HYDRO_INTERNAL_CHUNKBYTES : 0;
                st[i + j] = _mm256_loadu_si256(
                    (const __m256i *) (const void *) &in[chunk + offset + 8 * (size_t) i]);
            }
            hydro_internal_transpose_x4(&st[i]);
        }
        if (offset + HYDRO_INTERNAL_BLOCKBYTES < HYDRO_INTERNAL_CHUNKBYTES) {
            st[16] = HYDRO_INTERNAL_X4_IOTA(st[16], middle);
        } else {
            st[16] = HYDRO_INTERNAL_X4_XOR(
                st[16], _mm256_setr_epi64x((long long) first, (long long) last, (long long) last,
                                           (long long) last));
        }
        hydro_internal_keccak12_x4(st);
    }
    for (i = 0; i < 9; i++) {
        inner[i] = (uint64_t) _mm256_extract_epi64(st[16 + i], 0);
    }
    for (i = 0; i < 8; i += 4) {
        hydro_internal_transpose_x4(&st[i]);
        for (j = 0; j < 4; j++) {
            _mm256_storeu_si256((__m256i *) (void *) &cvs[j * HYDRO_INTERNAL_CVBYTES + 8 * i],
                                st[i + j]);
        }
    }
    HYDRO_INTERNAL_WIPE_OBJECT(&st);
}

__unsafe HYDRO_INTERNAL_AVX2 static void
hydro_internal_xor_blocks_x4(uint8_t buf[4 * HYDRO_INTERNAL_BLOCKBYTES], const uint64_t inner[9],
                             uint64_t index)
{
    __m256i  st[25];
    __m256i *p;
    int      i, j;

    st[0] = _mm256_add_epi64(HYDRO_INTERNAL_X4_SET1(index), _mm256_setr_epi64x(0, 1, 2, 3));
    for (i = 1; i < 16; i++) {
        st[i] = _mm256_setzero_si256();
    }
    for (i = 0; i < 9; i++) {
        st[16 + i] = HYDRO_INTERNAL_X4_SET1(inner[i]);
    }
    hydro_internal_keccak12_x4(st);
    for (i = 0; i < 16; i += 4) {
        hydro_internal_transpose_x4(&st[i]);
        for (j = 0; j < 4; j++) {
            p = (__m256i *) (void *) &buf[j * HYDRO_INTERNAL_BLOCKBYTES + 8 * i];
            _mm256_storeu_si256(p, HYDRO_INTERNAL_X4_XOR(_mm256_loadu_si256(p), st[i + j]));
        }
    }
    HYDRO_INTERNAL_WIPE_OBJECT(&st);
}

/*
 * 32-bit CPUs also use this.
 * Bit interleaving is slower with 12 rounds, because of the conversions.
 */

#define HYDRO_INTERNAL_ROTL64(X, N) (((X) << (N)) | ((X) >> ((64 - (N)) & 63)))

#define HYDRO_INTERNAL_X1_V                   uint64_t
#define HYDRO_INTERNAL_X1_XOR5(A, B, C, D, E) ((A) ^ (B) ^ (C) ^ (D) ^ (E))
#define HYDRO_INTERNAL_X1_THETA(A, B)         ((A) ^ HYDRO_INTERNAL_ROTL64(B, 1))
#define HYDRO_INTERNAL_X1_RHO(A, B, N)        HYDRO_INTERNAL_ROTL64((A) ^ (B), N)
#define HYDRO_INTERNAL_X1_CHI(A, B, C)        ((A) ^ (~(B) & (C)))
#define HYDRO_INTERNAL_X1_IOTA(A, RC)         ((A) ^ (RC))

static void
hydro_internal_keccak12(uint64_t st[25])
{
    uint64_t tmp[25];
    int      i;

    for (i = 0; i < HYDRO_INTERNAL_KECCAK_ROUNDS; i += 2) {
        HYDRO_INTERNAL_KECCAK_ROUND(HYDRO_INTERNAL_X1, tmp, st, hydro_internal_keccak_rc[i]);
        HYDRO_INTERNAL_KECCAK_ROUND(HYDRO_INTERNAL_X1, st, tmp, hydro_internal_keccak_rc[i + 1]);
    }
}

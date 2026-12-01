/* safecc doesn't accept the casts in <arm_neon.h>. */
#define HYDRO_INTERNAL_X2_UNSAFE __unsafe

#define HYDRO_INTERNAL_X2_V                   uint64x2_t
#define HYDRO_INTERNAL_X2_XOR(A, B)           veorq_u64(A, B)
#define HYDRO_INTERNAL_X2_XOR5(A, B, C, D, E) veor3q_u64(veor3q_u64(A, B, C), D, E)
#define HYDRO_INTERNAL_X2_THETA(A, B)         vrax1q_u64(A, B)
#define HYDRO_INTERNAL_X2_RHO(A, B, N)        vxarq_u64(A, B, (64 - (N)) & 63)
#define HYDRO_INTERNAL_X2_CHI(A, B, C)        vbcaxq_u64(A, C, B)
#define HYDRO_INTERNAL_X2_IOTA(A, RC)         veorq_u64(A, vdupq_n_u64(RC))
#define HYDRO_INTERNAL_X2_SET1(A)             vdupq_n_u64(A)
#define HYDRO_INTERNAL_X2_SET(A, B)           vcombine_u64(vcreate_u64(A), vcreate_u64(B))
#define HYDRO_INTERNAL_X2_GET0(A)             vgetq_lane_u64(A, 0)
#define HYDRO_INTERNAL_X2_LOW(A, B)           vzip1q_u64(A, B)
#define HYDRO_INTERNAL_X2_HIGH(A, B)          vzip2q_u64(A, B)
#define HYDRO_INTERNAL_X2_LOAD(P)             vreinterpretq_u64_u8(vld1q_u8(P))
#define HYDRO_INTERNAL_X2_STORE(P, A)         vst1q_u8(P, vreinterpretq_u8_u64(A))

#include "x2.h"

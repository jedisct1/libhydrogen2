#define HYDRO_INTERNAL_X2_V          __m128i
#define HYDRO_INTERNAL_X2_XOR(A, B)  _mm_xor_si128(A, B)
#define HYDRO_INTERNAL_X2_ROTL(A, N) _mm_or_si128(_mm_slli_epi64(A, N), _mm_srli_epi64(A, 64 - (N)))
#define HYDRO_INTERNAL_X2_ANDNOT(A, B) _mm_andnot_si128(B, A)
#define HYDRO_INTERNAL_X2_SET1(A)      _mm_set1_epi64x((long long) (A))
#define HYDRO_INTERNAL_X2_SET(A, B)    _mm_set_epi64x((long long) (B), (long long) (A))
#define HYDRO_INTERNAL_X2_GET0(A)      ((uint64_t) _mm_cvtsi128_si64(A))
#define HYDRO_INTERNAL_X2_LOW(A, B)    _mm_unpacklo_epi64(A, B)
#define HYDRO_INTERNAL_X2_HIGH(A, B)   _mm_unpackhi_epi64(A, B)

#include "x2.h"

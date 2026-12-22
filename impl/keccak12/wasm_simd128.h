/* safecc can't check shuffles yet. */
#define HYDRO_INTERNAL_X2_UNSAFE __unsafe

#define HYDRO_INTERNAL_X2_V          v128_t
#define HYDRO_INTERNAL_X2_XOR(A, B)  wasm_v128_xor(A, B)
#define HYDRO_INTERNAL_X2_ROTL(A, N) wasm_v128_or(wasm_i64x2_shl(A, N), wasm_u64x2_shr(A, 64 - (N)))
#define HYDRO_INTERNAL_X2_ANDNOT(A, B) wasm_v128_andnot(A, B)
#define HYDRO_INTERNAL_X2_SET1(A)      wasm_i64x2_splat((long long) (A))
#define HYDRO_INTERNAL_X2_SET(A, B)    wasm_i64x2_make((long long) (A), (long long) (B))
#define HYDRO_INTERNAL_X2_GET0(A)      ((uint64_t) wasm_i64x2_extract_lane(A, 0))
#define HYDRO_INTERNAL_X2_LOW(A, B)    wasm_i64x2_shuffle(A, B, 0, 2)
#define HYDRO_INTERNAL_X2_HIGH(A, B)   wasm_i64x2_shuffle(A, B, 1, 3)
#define HYDRO_INTERNAL_X2_LOAD(P)      wasm_v128_load(P)
#define HYDRO_INTERNAL_X2_STORE(P, A)  wasm_v128_store(P, A)

#include "x2.h"

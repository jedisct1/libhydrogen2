/*
 * UOV-Is signatures: 96 vinegar and 64 oil variables in GF(16).
 *
 * A public key is made of three matrices. Every entry is a vector of 64 elements, one per equation.
 *
 *   P1  96 x 96, upper triangle  from a seed
 *   P2  96 x 64                  from a seed
 *   P3  64 x 64, upper triangle
 *
 * The secret key is O, a 96 x 64 matrix.
 *
 * P1 and P2 take 337.5 KiB, so they are computed again every time, in small pieces. Expanded keys store them.
 */

#define HYDRO_INTERNAL_UOV_V 96
#define HYDRO_INTERNAL_UOV_O 64

#define HYDRO_INTERNAL_UOV_UPPERBYTES(SIZE) \
    ((size_t) HYDRO_INTERNAL_GFVEC_BYTES * (SIZE) * ((SIZE) + 1) / 2)

#define HYDRO_INTERNAL_UOV_VBYTES         (HYDRO_INTERNAL_UOV_V / 2)
#define HYDRO_INTERNAL_UOV_OBYTES         (HYDRO_INTERNAL_UOV_VBYTES * HYDRO_INTERNAL_UOV_O)
#define HYDRO_INTERNAL_UOV_P3BYTES        HYDRO_INTERNAL_UOV_UPPERBYTES(HYDRO_INTERNAL_UOV_O)
#define HYDRO_INTERNAL_UOV_PKSEEDBYTES    32
#define HYDRO_INTERNAL_UOV_SALTBYTES      16
#define HYDRO_INTERNAL_UOV_MSGDIGESTBYTES 64

#define HYDRO_INTERNAL_UOV_SK_SEED   HYDRO_HEADERBYTES
#define HYDRO_INTERNAL_UOV_SK_DIGEST (HYDRO_HEADERBYTES + 32)

HYDRO_INTERNAL_STATIC_ASSERT(uov_equations, HYDRO_INTERNAL_UOV_O == HYDRO_INTERNAL_GFVEC_ELEMS);

#include "uov_hash.h"

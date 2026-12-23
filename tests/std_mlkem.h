/* The five functions of FIPS 203, instead of the ones in impl/mlkem768_hash.h. */

#include "std_primitives.h"

#define HYDRO_INTERNAL_MLKEM_XOF_READBYTES 168

typedef std_sponge hydro_internal_mlkem_xof;

static void
hydro_internal_mlkem_xof_start(hydro_internal_mlkem_xof *xof, const uint8_t rho[32], uint8_t x,
                               uint8_t y)
{
    const uint8_t xy[2] = { x, y };

    std_sponge_init(xof, STD_SHAKE128);
    std_sponge_absorb(xof, rho, 32);
    std_sponge_absorb(xof, xy, sizeof xy);
}

static void
hydro_internal_mlkem_xof_read(hydro_internal_mlkem_xof *xof,
                              uint8_t                   out[HYDRO_INTERNAL_MLKEM_XOF_READBYTES])
{
    std_sponge_squeeze(xof, out, HYDRO_INTERNAL_MLKEM_XOF_READBYTES);
}

static void
hydro_internal_mlkem_prf(uint8_t out[HYDRO_INTERNAL_MLKEM_PRFBYTES], const uint8_t sigma[32],
                         uint8_t n)
{
    std_hash(out, HYDRO_INTERNAL_MLKEM_PRFBYTES, STD_SHAKE256, sigma, 32, &n, 1);
}

static void
hydro_internal_mlkem_h(uint8_t out[32], const uint8_t *in, size_t len)
{
    std_hash(out, 32, STD_SHA3_256, in, len, NULL, 0);
}

static void
hydro_internal_mlkem_g(uint8_t out[64], const uint8_t *in, size_t len)
{
    std_hash(out, 64, STD_SHA3_512, in, len, NULL, 0);
}

static void
hydro_internal_mlkem_j(uint8_t out[32], const uint8_t z[32],
                       const uint8_t ct[HYDRO_INTERNAL_MLKEM_CTBYTES])
{
    std_hash(out, 32, STD_SHAKE256, z, 32, ct, HYDRO_INTERNAL_MLKEM_CTBYTES);
}

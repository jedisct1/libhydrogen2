/* These replace SHA3 and SHAKE. */

/* A polynomial takes 4 blocks on average. */
#if HYDRO_INTERNAL_MAX_WAYS == 1
#    define HYDRO_INTERNAL_MLKEM_XOF_READBLOCKS 1
#else
#    define HYDRO_INTERNAL_MLKEM_XOF_READBLOCKS 4
#endif
#define HYDRO_INTERNAL_MLKEM_XOF_READBYTES \
    (HYDRO_INTERNAL_MLKEM_XOF_READBLOCKS * HYDRO_INTERNAL_BLOCKBYTES)

typedef struct hydro_internal_mlkem_xof {
    uint64_t st[25];
    uint64_t index;
} hydro_internal_mlkem_xof;

static void
hydro_internal_mlkem_xof_start(hydro_internal_mlkem_xof *xof, const uint8_t rho[32], uint8_t x,
                               uint8_t y)
{
    uint8_t in[32 + 1 + 1];

    hydro_internal_memcpy(in, rho, 32);
    in[32] = x;
    in[33] = y;
    hydro_internal_duplex_setup(xof->st, hydro_internal_in(NULL, 0), 0, in, sizeof in,
                                HYDRO_INTERNAL_TRAILER_MLKEM_XOF);
    hydro_internal_stream_start(xof->st);
    xof->index = 0;
}

static void
hydro_internal_mlkem_xof_read(hydro_internal_mlkem_xof *xof,
                              uint8_t                   out[HYDRO_INTERNAL_MLKEM_XOF_READBYTES])
{
    hydro_internal_stream_read(out, HYDRO_INTERNAL_MLKEM_XOF_READBYTES, xof->st, xof->index);
    xof->index += HYDRO_INTERNAL_MLKEM_XOF_READBLOCKS;
}

static void
hydro_internal_mlkem_prf(uint8_t out[HYDRO_INTERNAL_MLKEM_PRFBYTES], const uint8_t sigma[32],
                         uint8_t n)
{
    const uint8_t in[1] = { n };

    hydro_internal_prf(out, HYDRO_INTERNAL_MLKEM_PRFBYTES, sigma, 32, in, sizeof in,
                       HYDRO_INTERNAL_TRAILER_MLKEM_PRF);
}

static void
hydro_internal_mlkem_h(uint8_t out[32], const uint8_t *__counted_by(len) in, size_t len)
{
    hydro_internal_prf(out, 32, hydro_internal_in(NULL, 0), 0, in, len,
                       HYDRO_INTERNAL_TRAILER_MLKEM_H);
}

static void
hydro_internal_mlkem_g(uint8_t out[64], const uint8_t *__counted_by(len) in, size_t len)
{
    hydro_internal_prf(out, 64, hydro_internal_in(NULL, 0), 0, in, len,
                       HYDRO_INTERNAL_TRAILER_MLKEM_G);
}

static void
hydro_internal_mlkem_j(uint8_t out[32], const uint8_t z[32],
                       const uint8_t ct[HYDRO_INTERNAL_MLKEM_CTBYTES])
{
    hydro_internal_prf(out, 32, z, 32, ct, HYDRO_INTERNAL_MLKEM_CTBYTES,
                       HYDRO_INTERNAL_TRAILER_MLKEM_J);
}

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
#define HYDRO_INTERNAL_UOV_P1BYTES        HYDRO_INTERNAL_UOV_UPPERBYTES(HYDRO_INTERNAL_UOV_V)
#define HYDRO_INTERNAL_UOV_P3BYTES        HYDRO_INTERNAL_UOV_UPPERBYTES(HYDRO_INTERNAL_UOV_O)
#define HYDRO_INTERNAL_UOV_PKSEEDBYTES    32
#define HYDRO_INTERNAL_UOV_SALTBYTES      16
#define HYDRO_INTERNAL_UOV_MSGDIGESTBYTES 64

#define HYDRO_INTERNAL_UOV_SK_SEED   HYDRO_HEADERBYTES
#define HYDRO_INTERNAL_UOV_SK_DIGEST (HYDRO_HEADERBYTES + 32)

/* How much of P1 and P2 is computed at once. */
#define HYDRO_INTERNAL_UOV_BUFBYTES (HYDRO_INTERNAL_MAX_WAYS * HYDRO_INTERNAL_BLOCKBYTES)

HYDRO_INTERNAL_STATIC_ASSERT(uov_equations, HYDRO_INTERNAL_UOV_O == HYDRO_INTERNAL_GFVEC_ELEMS);
HYDRO_INTERNAL_STATIC_ASSERT(uov_vectors,
                             HYDRO_INTERNAL_UOV_BUFBYTES % HYDRO_INTERNAL_GFVEC_BYTES == 0 &&
                                 HYDRO_INTERNAL_UOV_VBYTES % 8 == 0);
HYDRO_INTERNAL_STATIC_ASSERT(uov_p2_start,
                             HYDRO_INTERNAL_UOV_P1BYTES % HYDRO_INTERNAL_BLOCKBYTES == 0);

#include "uov_hash.h"

/* Reads P1, then P2. */
typedef struct hydro_internal_uov_reader {
    hydro_internal_uov_stream stream;
    uint32_t                  index;
    size_t                    pos;
    uint8_t                   buf[HYDRO_INTERNAL_UOV_BUFBYTES];
} hydro_internal_uov_reader;

static void
hydro_internal_uov_reader_start(hydro_internal_uov_reader *reader,
                                const uint8_t              pk_seed[HYDRO_INTERNAL_UOV_PKSEEDBYTES],
                                uint32_t                   index)
{
    hydro_internal_uov_stream_start(&reader->stream, pk_seed);
    reader->index = index;
    reader->pos   = sizeof reader->buf;
}

HYDRO_INTERNAL_INLINE void
hydro_internal_uov_reader_next(hydro_internal_uov_reader *reader, hydro_internal_gfvec *v)
{
    if (reader->pos == sizeof reader->buf) {
        hydro_internal_uov_stream_read(&reader->stream, reader->buf, sizeof reader->buf,
                                       reader->index);
        reader->index += HYDRO_INTERNAL_MAX_WAYS;
        reader->pos = 0;
    }
    hydro_internal_gfvec_load(v, &reader->buf[reader->pos]);
    reader->pos += HYDRO_INTERNAL_GFVEC_BYTES;
}

HYDRO_INTERNAL_INLINE size_t
hydro_internal_uov_upper_offset(size_t size, size_t row, size_t col)
{
    return HYDRO_INTERNAL_GFVEC_BYTES * (row * (2 * size - row + 1) / 2 + (col - row));
}

HYDRO_INTERNAL_INLINE uint32_t
hydro_internal_uov_o_get(const uint8_t o[HYDRO_INTERNAL_UOV_OBYTES], size_t row, size_t col)
{
    return hydro_internal_gf_get(o, HYDRO_INTERNAL_UOV_OBYTES, HYDRO_INTERNAL_UOV_V * col + row);
}

/*
 * P3 = upper(O^T * (P1 * O + P2))
 * upper() adds what is below the diagonal to the other side.
 */
static HYDRO_INTERNAL_NOINLINE void
hydro_internal_uov_public(uint8_t       pk_seed[HYDRO_INTERNAL_UOV_PKSEEDBYTES],
                          uint8_t       p3[HYDRO_INTERNAL_UOV_P3BYTES],
                          const uint8_t sk_seed[32])
{
    const uint32_t zero = hydro_internal_optblocker;
    uint8_t                    o[HYDRO_INTERNAL_UOV_OBYTES];
    hydro_internal_gfvec       sums[HYDRO_INTERNAL_UOV_O]; /* A row of P1 * O + P2 */
    hydro_internal_uov_reader  p1;
    hydro_internal_uov_reader  p2;
    hydro_internal_gfmultiples multiples;
    hydro_internal_gfvec       v;
    size_t                     row, col, i;

    hydro_internal_uov_expand_seed(pk_seed, o, sk_seed);
    hydro_internal_uov_reader_start(&p1, pk_seed, 0);
    hydro_internal_uov_reader_start(&p2, pk_seed,
                                    HYDRO_INTERNAL_UOV_P1BYTES / HYDRO_INTERNAL_BLOCKBYTES);
    hydro_internal_memset(p3, 0, HYDRO_INTERNAL_UOV_P3BYTES);
    for (row = 0; row < HYDRO_INTERNAL_UOV_V; row++) {
        for (i = 0; i < HYDRO_INTERNAL_UOV_O; i++) {
            hydro_internal_uov_reader_next(&p2, &sums[i]);
        }
        for (col = row; col < HYDRO_INTERNAL_UOV_V; col++) {
            hydro_internal_uov_reader_next(&p1, &v);
            hydro_internal_gf_multiples(&multiples, &v);
            for (i = 0; i < HYDRO_INTERNAL_UOV_O; i++) {
                hydro_internal_gfvec_add_multiple(&sums[i], &multiples,
                                                  hydro_internal_uov_o_get(o, col, i), zero);
            }
        }
        for (col = 0; col < HYDRO_INTERNAL_UOV_O; col++) {
            hydro_internal_gf_multiples(&multiples, &sums[col]);
            for (i = 0; i < HYDRO_INTERNAL_UOV_O; i++) {
                hydro_internal_gfvec_add_multiple_to(
                    &p3[hydro_internal_uov_upper_offset(
                        HYDRO_INTERNAL_UOV_O, HYDRO_INTERNAL_MIN(i, col), i < col ? col : i)],
                    &multiples, hydro_internal_uov_o_get(o, row, i), zero);
            }
        }
    }
    hydro_internal_wipe(o, sizeof o);
    HYDRO_INTERNAL_WIPE_OBJECT(&sums);
}

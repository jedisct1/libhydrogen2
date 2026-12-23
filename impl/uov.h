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
#define HYDRO_INTERNAL_UOV_WBYTES         ((HYDRO_INTERNAL_UOV_V + HYDRO_INTERNAL_UOV_O) / 2)
#define HYDRO_INTERNAL_UOV_OBYTES         (HYDRO_INTERNAL_UOV_VBYTES * HYDRO_INTERNAL_UOV_O)
#define HYDRO_INTERNAL_UOV_P1BYTES        HYDRO_INTERNAL_UOV_UPPERBYTES(HYDRO_INTERNAL_UOV_V)
#define HYDRO_INTERNAL_UOV_P2BYTES \
    ((size_t) HYDRO_INTERNAL_GFVEC_BYTES * HYDRO_INTERNAL_UOV_V * HYDRO_INTERNAL_UOV_O)
#define HYDRO_INTERNAL_UOV_P3BYTES        HYDRO_INTERNAL_UOV_UPPERBYTES(HYDRO_INTERNAL_UOV_O)
#define HYDRO_INTERNAL_UOV_PKSEEDBYTES    32
#define HYDRO_INTERNAL_UOV_SALTBYTES      16
#define HYDRO_INTERNAL_UOV_MSGDIGESTBYTES 64
#define HYDRO_INTERNAL_UOV_MAX_ATTEMPTS   256

#define HYDRO_INTERNAL_UOV_PK_P3     (HYDRO_HEADERBYTES + HYDRO_INTERNAL_UOV_PKSEEDBYTES)
#define HYDRO_INTERNAL_UOV_SK_SEED   HYDRO_HEADERBYTES
#define HYDRO_INTERNAL_UOV_SK_DIGEST (HYDRO_HEADERBYTES + 32)
#define HYDRO_INTERNAL_UOV_SIG_W     HYDRO_HEADERBYTES
#define HYDRO_INTERNAL_UOV_SIG_SALT  (HYDRO_HEADERBYTES + HYDRO_INTERNAL_UOV_WBYTES)

#define HYDRO_INTERNAL_UOV_SK_P1     HYDRO_INTERNAL_UOV_OBYTES
#define HYDRO_INTERNAL_UOV_SK_S      (HYDRO_INTERNAL_UOV_SK_P1 + HYDRO_INTERNAL_UOV_P1BYTES)
#define HYDRO_INTERNAL_UOV_OP1SBYTES (HYDRO_INTERNAL_UOV_SK_S + HYDRO_INTERNAL_UOV_P2BYTES)

/* How much of P1 and P2 is computed at once. */
#define HYDRO_INTERNAL_UOV_BUFBYTES (HYDRO_INTERNAL_MAX_WAYS * HYDRO_INTERNAL_BLOCKBYTES)

HYDRO_INTERNAL_STATIC_ASSERT(uov_pkbytes, HYDRO_INTERNAL_UOV_PK_P3 + HYDRO_INTERNAL_UOV_P3BYTES ==
                                              HYDRO_SIGN_PUBLICKEYBYTES);
HYDRO_INTERNAL_STATIC_ASSERT(uov_sigbytes, HYDRO_INTERNAL_UOV_SIG_SALT +
                                                   HYDRO_INTERNAL_UOV_SALTBYTES ==
                                               HYDRO_SIGN_BYTES);
HYDRO_INTERNAL_STATIC_ASSERT(uov_equations, HYDRO_INTERNAL_UOV_O == HYDRO_INTERNAL_GFVEC_ELEMS);
HYDRO_INTERNAL_STATIC_ASSERT(uov_vectors,
                             HYDRO_INTERNAL_UOV_BUFBYTES % HYDRO_INTERNAL_GFVEC_BYTES == 0 &&
                                 HYDRO_INTERNAL_UOV_VBYTES % 8 == 0);
HYDRO_INTERNAL_STATIC_ASSERT(uov_p2_start,
                             HYDRO_INTERNAL_UOV_P1BYTES % HYDRO_INTERNAL_BLOCKBYTES == 0);

#ifdef HYDRO_TEST_STD_PRIMITIVES
#    include "../tests/std_uov.h"
#else
#    include "uov_hash.h"
#endif

#ifdef HYDRO_TEST_HOOKS
#    define HYDRO_INTERNAL_UOV_FAULT_O 1
#    define HYDRO_INTERNAL_UOV_FAULT_Y 2
#    define HYDRO_INTERNAL_UOV_FAULT_V 3
#    define HYDRO_INTERNAL_UOV_FAULT_L 4

__unsafe int hydro_internal_test_uov_fault = 0;

#    define HYDRO_INTERNAL_UOV_FAULT(WHERE, X)                              \
        do {                                                                \
            if (hydro_internal_test_uov_fault == (WHERE)) {                 \
                (X) ^= 1U;                                                  \
            }                                                               \
        } while (0)
#else
#    define HYDRO_INTERNAL_UOV_FAULT(WHERE, X) \
        do {                                   \
        } while (0)
#endif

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

/* v += O * x */
static void
hydro_internal_uov_add_o_times(uint8_t       v[HYDRO_INTERNAL_UOV_VBYTES],
                               const uint8_t o[HYDRO_INTERNAL_UOV_OBYTES],
                               const uint8_t x[HYDRO_INTERNAL_GFVEC_BYTES])
{
    const uint32_t zero = hydro_internal_optblocker;
    hydro_internal_gfmasks masks;
    uint64_t               lane;
    size_t                 col, i;

    for (col = 0; col < HYDRO_INTERNAL_UOV_O; col++) {
        hydro_internal_gf_masks(&masks, hydro_internal_gf_get(x, HYDRO_INTERNAL_GFVEC_BYTES, col),
                                zero);
        for (i = 0; i < HYDRO_INTERNAL_UOV_VBYTES; i += 8) {
            lane = hydro_internal_load64_le(&o[HYDRO_INTERNAL_UOV_VBYTES * col + i]);
            hydro_internal_store64_le(&v[i], hydro_internal_load64_le(&v[i]) ^
                                                 hydro_internal_gf_lane_mul(lane, &masks));
        }
    }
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

/* total += x[row] * (the sum of x[first + i] * entries[i]) */
static void
hydro_internal_uov_add_stored_row(hydro_internal_gfsum *total,
                                  const uint8_t *__counted_by(count * HYDRO_INTERNAL_GFVEC_BYTES)
                                      entries,
                                  size_t count, const uint8_t x[HYDRO_INTERNAL_UOV_WBYTES],
                                  size_t row, size_t first)
{
    const uint32_t zero = hydro_internal_optblocker;
    hydro_internal_gfsum sum;
    hydro_internal_gfvec v;
    size_t               i;

    hydro_internal_gfsum_init(&sum);
    for (i = 0; i < count; i++) {
        hydro_internal_gfvec_load(&v, &entries[HYDRO_INTERNAL_GFVEC_BYTES * i]);
        hydro_internal_gfsum_add(
            &sum, &v, hydro_internal_gf_get(x, HYDRO_INTERNAL_UOV_WBYTES, first + i), zero);
    }
    hydro_internal_gfsum_value(&v, &sum);
    hydro_internal_gfsum_add(total, &v, hydro_internal_gf_get(x, HYDRO_INTERNAL_UOV_WBYTES, row),
                             zero);
}

/* The same thing, but the entries of P1 or P2 are computed when they are needed. */
static void
hydro_internal_uov_add_row(hydro_internal_gfsum *total, hydro_internal_uov_reader *reader,
                           size_t count, const uint8_t x[HYDRO_INTERNAL_UOV_WBYTES], size_t row,
                           size_t first)
{
    const uint32_t zero = hydro_internal_optblocker;
    hydro_internal_gfsum sum;
    hydro_internal_gfvec v;
    size_t               i;

    hydro_internal_gfsum_init(&sum);
    for (i = 0; i < count; i++) {
        hydro_internal_uov_reader_next(reader, &v);
        hydro_internal_gfsum_add(
            &sum, &v, hydro_internal_gf_get(x, HYDRO_INTERNAL_UOV_WBYTES, first + i), zero);
    }
    hydro_internal_gfsum_value(&v, &sum);
    hydro_internal_gfsum_add(total, &v, hydro_internal_gf_get(x, HYDRO_INTERNAL_UOV_WBYTES, row),
                             zero);
}

static void
hydro_internal_uov_add_p3(hydro_internal_gfsum *total, const uint8_t p3[HYDRO_INTERNAL_UOV_P3BYTES],
                          const uint8_t w[HYDRO_INTERNAL_UOV_WBYTES])
{
    size_t row;

    for (row = 0; row < HYDRO_INTERNAL_UOV_O; row++) {
        hydro_internal_uov_add_stored_row(
            total, &p3[hydro_internal_uov_upper_offset(HYDRO_INTERNAL_UOV_O, row, row)],
            HYDRO_INTERNAL_UOV_O - row, w, HYDRO_INTERNAL_UOV_V + row, HYDRO_INTERNAL_UOV_V + row);
    }
}

/* The signature is valid if `y` is the target. */
static void
hydro_internal_uov_evaluate(uint8_t       y[HYDRO_INTERNAL_GFVEC_BYTES],
                            const uint8_t w[HYDRO_INTERNAL_UOV_WBYTES],
                            const uint8_t pk_seed[HYDRO_INTERNAL_UOV_PKSEEDBYTES],
                            const uint8_t p3[HYDRO_INTERNAL_UOV_P3BYTES])
{
    hydro_internal_uov_reader reader;
    hydro_internal_gfsum      total;
    hydro_internal_gfvec      v;
    size_t                    row;

    hydro_internal_gfsum_init(&total);
    hydro_internal_uov_reader_start(&reader, pk_seed, 0);
    for (row = 0; row < HYDRO_INTERNAL_UOV_V; row++) {
        hydro_internal_uov_add_row(&total, &reader, HYDRO_INTERNAL_UOV_V - row, w, row, row);
    }
    for (row = 0; row < HYDRO_INTERNAL_UOV_V; row++) {
        hydro_internal_uov_add_row(&total, &reader, HYDRO_INTERNAL_UOV_O, w, row,
                                   HYDRO_INTERNAL_UOV_V);
    }
    hydro_internal_uov_add_p3(&total, p3, w);
    hydro_internal_gfsum_value(&v, &total);
    hydro_internal_gfvec_store(y, &v);
}

/* Once the vinegar variables are known, this is a linear system: l * x + constant = y. */
static uint32_t
hydro_internal_uov_find_oil(uint8_t                     w[HYDRO_INTERNAL_UOV_WBYTES],
                            hydro_internal_gfvec        l[HYDRO_INTERNAL_UOV_O],
                            const hydro_internal_gfsum *constant,
                            const uint8_t               y[HYDRO_INTERNAL_GFVEC_BYTES],
                            const uint8_t               v[HYDRO_INTERNAL_UOV_VBYTES],
                            const uint8_t               o[HYDRO_INTERNAL_UOV_OBYTES])
{
    hydro_internal_gfvec rhs;
    uint8_t              x[HYDRO_INTERNAL_UOV_O];
    uint32_t             ok;
    size_t               i;

    HYDRO_INTERNAL_UOV_FAULT(HYDRO_INTERNAL_UOV_FAULT_L, l[0].lanes[0]);
    hydro_internal_gfsum_value(&rhs, constant);
    for (i = 0; i < HYDRO_INTERNAL_UOV_O; i++) {
        x[i] = (uint8_t) (hydro_internal_gfvec_get(&rhs, i) ^
                          hydro_internal_gf_get(y, HYDRO_INTERNAL_GFVEC_BYTES, i));
    }
    hydro_internal_gf_transpose(l);
    ok = hydro_internal_gf_solve(x, l);
    for (i = 0; i < HYDRO_INTERNAL_UOV_O / 2; i++) {
        w[HYDRO_INTERNAL_UOV_VBYTES + i] = (uint8_t) (x[2 * i] | (x[2 * i + 1] << 4));
    }
    hydro_internal_memcpy(w, v, HYDRO_INTERNAL_UOV_VBYTES);
    hydro_internal_uov_add_o_times(w, o, &w[HYDRO_INTERNAL_UOV_VBYTES]);

    return ok;
}

/* Returns 1 if these vinegar variables give exactly one solution, 0 otherwise. */
static HYDRO_INTERNAL_NOINLINE uint32_t
hydro_internal_uov_attempt(uint8_t       w[HYDRO_INTERNAL_UOV_WBYTES],
                           const uint8_t y[HYDRO_INTERNAL_GFVEC_BYTES],
                           const uint8_t v[HYDRO_INTERNAL_UOV_VBYTES], const uint8_t sk_seed[32])
{
    const uint32_t zero = hydro_internal_optblocker;
    uint8_t                   pk_seed[HYDRO_INTERNAL_UOV_PKSEEDBYTES];
    uint8_t                   o[HYDRO_INTERNAL_UOV_OBYTES];
    hydro_internal_gfvec      l[HYDRO_INTERNAL_UOV_O];
    hydro_internal_gfvec      t[HYDRO_INTERNAL_UOV_V]; /* v^T * (P1 + P1^T) */
    hydro_internal_uov_reader reader;
    hydro_internal_gfsum      constant;
    hydro_internal_gfsum      sum;
    hydro_internal_gfvec      entry;
    hydro_internal_gfmasks    v_row;
    size_t                    row, col, i;
    uint32_t                  ok;

    hydro_internal_uov_expand_seed(pk_seed, o, sk_seed);
    HYDRO_INTERNAL_UOV_FAULT(HYDRO_INTERNAL_UOV_FAULT_O, o[0]);
    hydro_internal_uov_reader_start(&reader, pk_seed, 0);
    hydro_internal_gfsum_init(&constant);
    for (col = 0; col < HYDRO_INTERNAL_UOV_V; col++) {
        hydro_internal_gfvec_zero(&t[col]);
    }
    for (row = 0; row < HYDRO_INTERNAL_UOV_V; row++) {
        hydro_internal_gf_masks(&v_row, hydro_internal_gf_get(v, HYDRO_INTERNAL_UOV_VBYTES, row),
                                zero);
        hydro_internal_gfsum_init(&sum);
        for (col = row; col < HYDRO_INTERNAL_UOV_V; col++) {
            hydro_internal_uov_reader_next(&reader, &entry);
            hydro_internal_gfvec_add_scaled(&t[col], &entry, &v_row);
            hydro_internal_gfsum_add(&sum, &entry,
                                     hydro_internal_gf_get(v, HYDRO_INTERNAL_UOV_VBYTES, col),
                                     zero);
        }
        /* The diagonal is added twice to t[row], so it disappears. */
        hydro_internal_gfsum_value(&entry, &sum);
        for (i = 0; i < HYDRO_INTERNAL_GFVEC_LANES; i++) {
            t[row].lanes[i] ^= entry.lanes[i];
        }
        hydro_internal_gfsum_add(&constant, &entry,
                                 hydro_internal_gf_get(v, HYDRO_INTERNAL_UOV_VBYTES, row), zero);
    }
    /* l = t * O + v^T * P2 */
    for (col = 0; col < HYDRO_INTERNAL_UOV_O; col++) {
        hydro_internal_gfsum_init(&sum);
        for (row = 0; row < HYDRO_INTERNAL_UOV_V; row++) {
            hydro_internal_gfsum_add(&sum, &t[row], hydro_internal_uov_o_get(o, row, col), zero);
        }
        hydro_internal_gfsum_value(&l[col], &sum);
    }
    for (row = 0; row < HYDRO_INTERNAL_UOV_V; row++) {
        hydro_internal_gf_masks(&v_row, hydro_internal_gf_get(v, HYDRO_INTERNAL_UOV_VBYTES, row),
                                zero);
        for (col = 0; col < HYDRO_INTERNAL_UOV_O; col++) {
            hydro_internal_uov_reader_next(&reader, &entry);
            hydro_internal_gfvec_add_scaled(&l[col], &entry, &v_row);
        }
    }
    ok = hydro_internal_uov_find_oil(w, l, &constant, y, v, o);
    hydro_internal_wipe(o, sizeof o);
    HYDRO_INTERNAL_WIPE_OBJECT(&l);
    HYDRO_INTERNAL_WIPE_OBJECT(&t);

    return ok;
}

#ifndef HYDRO_NO_UOV_EXPANDED

#    define HYDRO_INTERNAL_UOV_P123BYTES \
        (HYDRO_INTERNAL_UOV_P1BYTES + HYDRO_INTERNAL_UOV_P2BYTES + HYDRO_INTERNAL_UOV_P3BYTES)

HYDRO_INTERNAL_STATIC_ASSERT(uov_p123,
                             sizeof(((hydro_sign_pk_expanded *) 0)->p123) ==
                                 HYDRO_INTERNAL_UOV_P123BYTES);
HYDRO_INTERNAL_STATIC_ASSERT(uov_o_p1_s,
                             sizeof(((hydro_sign_sk_expanded *) 0)->o_p1_s) ==
                                 HYDRO_INTERNAL_UOV_OP1SBYTES);

static void
hydro_internal_uov_add_stored_p1(hydro_internal_gfsum *total,
                                 const uint8_t         p1[HYDRO_INTERNAL_UOV_P1BYTES],
                                 const uint8_t         w[HYDRO_INTERNAL_UOV_WBYTES])
{
    size_t row;

    for (row = 0; row < HYDRO_INTERNAL_UOV_V; row++) {
        hydro_internal_uov_add_stored_row(
            total, &p1[hydro_internal_uov_upper_offset(HYDRO_INTERNAL_UOV_V, row, row)],
            HYDRO_INTERNAL_UOV_V - row, w, row, row);
    }
}

static void
hydro_internal_uov_evaluate_expanded(uint8_t       y[HYDRO_INTERNAL_GFVEC_BYTES],
                                     const uint8_t w[HYDRO_INTERNAL_UOV_WBYTES],
                                     const uint8_t p123[HYDRO_INTERNAL_UOV_P123BYTES])
{
    hydro_internal_gfsum total;
    hydro_internal_gfvec v;
    size_t               row;

    hydro_internal_gfsum_init(&total);
    hydro_internal_uov_add_stored_p1(&total, p123, w);
    for (row = 0; row < HYDRO_INTERNAL_UOV_V; row++) {
        hydro_internal_uov_add_stored_row(
            &total,
            &p123[HYDRO_INTERNAL_UOV_P1BYTES +
                  HYDRO_INTERNAL_GFVEC_BYTES * HYDRO_INTERNAL_UOV_O * row],
            HYDRO_INTERNAL_UOV_O, w, row, HYDRO_INTERNAL_UOV_V);
    }
    hydro_internal_uov_add_p3(
        &total, &p123[HYDRO_INTERNAL_UOV_P1BYTES + HYDRO_INTERNAL_UOV_P2BYTES], w);
    hydro_internal_gfsum_value(&v, &total);
    hydro_internal_gfvec_store(y, &v);
}

static HYDRO_INTERNAL_NOINLINE uint32_t
hydro_internal_uov_attempt_expanded(uint8_t       w[HYDRO_INTERNAL_UOV_WBYTES],
                                    const uint8_t y[HYDRO_INTERNAL_GFVEC_BYTES],
                                    const uint8_t v[HYDRO_INTERNAL_UOV_VBYTES],
                                    const uint8_t o_p1_s[HYDRO_INTERNAL_UOV_OP1SBYTES])
{
    const uint32_t zero = hydro_internal_optblocker;
    uint8_t                w_without_oil[HYDRO_INTERNAL_UOV_WBYTES];
    hydro_internal_gfvec   l[HYDRO_INTERNAL_UOV_O];
    hydro_internal_gfsum   constant;
    hydro_internal_gfsum   sum;
    hydro_internal_gfvec   entry;
    size_t                 row, col;
    uint32_t               ok;

    hydro_internal_memset(w_without_oil, 0, sizeof w_without_oil);
    hydro_internal_memcpy(w_without_oil, v, HYDRO_INTERNAL_UOV_VBYTES);
    hydro_internal_gfsum_init(&constant);
    hydro_internal_uov_add_stored_p1(&constant, &o_p1_s[HYDRO_INTERNAL_UOV_SK_P1], w_without_oil);
    for (col = 0; col < HYDRO_INTERNAL_UOV_O; col++) {
        hydro_internal_gfsum_init(&sum);
        for (row = 0; row < HYDRO_INTERNAL_UOV_V; row++) {
            hydro_internal_gfvec_load(
                &entry, &o_p1_s[HYDRO_INTERNAL_UOV_SK_S +
                                HYDRO_INTERNAL_GFVEC_BYTES * (HYDRO_INTERNAL_UOV_O * row + col)]);
            hydro_internal_gfsum_add(&sum, &entry,
                                     hydro_internal_gf_get(v, HYDRO_INTERNAL_UOV_VBYTES, row),
                                     zero);
        }
        hydro_internal_gfsum_value(&l[col], &sum);
    }
    ok = hydro_internal_uov_find_oil(w, l, &constant, y, v, o_p1_s);
    hydro_internal_wipe(w_without_oil, sizeof w_without_oil);
    HYDRO_INTERNAL_WIPE_OBJECT(&l);

    return ok;
}

/* S = (P1 + P1^T) * O + P2. `s` contains P2 before the call. */
static void
hydro_internal_uov_expand_s(uint8_t       s[HYDRO_INTERNAL_UOV_P2BYTES],
                            const uint8_t p1[HYDRO_INTERNAL_UOV_P1BYTES],
                            const uint8_t o[HYDRO_INTERNAL_UOV_OBYTES])
{
    const uint32_t zero = hydro_internal_optblocker;
    hydro_internal_gfmultiples multiples;
    hydro_internal_gfvec       v;
    size_t                     row, col, i;

    for (row = 0; row < HYDRO_INTERNAL_UOV_V; row++) {
        for (col = row + 1; col < HYDRO_INTERNAL_UOV_V; col++) {
            hydro_internal_gfvec_load(
                &v, &p1[hydro_internal_uov_upper_offset(HYDRO_INTERNAL_UOV_V, row, col)]);
            hydro_internal_gf_multiples(&multiples, &v);
            for (i = 0; i < HYDRO_INTERNAL_UOV_O; i++) {
                hydro_internal_gfvec_add_multiple_to(
                    &s[HYDRO_INTERNAL_GFVEC_BYTES * (HYDRO_INTERNAL_UOV_O * row + i)], &multiples,
                    hydro_internal_uov_o_get(o, col, i), zero);
                hydro_internal_gfvec_add_multiple_to(
                    &s[HYDRO_INTERNAL_GFVEC_BYTES * (HYDRO_INTERNAL_UOV_O * col + i)], &multiples,
                    hydro_internal_uov_o_get(o, row, i), zero);
            }
        }
    }
}

#endif /* !HYDRO_NO_UOV_EXPANDED */

/* Returns the counter that worked, or -1. */
static int
hydro_internal_uov_create(uint8_t       csig[HYDRO_SIGN_BYTES],
                          const uint8_t sk[HYDRO_SIGN_SECRETKEYBYTES],
                          const uint8_t msg_digest[HYDRO_INTERNAL_UOV_MSGDIGESTBYTES],
                          const uint8_t *_Nullable
                          __counted_by_or_null(HYDRO_INTERNAL_UOV_OP1SBYTES) o_p1_s)
{
    uint8_t  rnd[16];
    uint8_t  y[HYDRO_INTERNAL_GFVEC_BYTES];
    uint8_t  v[HYDRO_INTERNAL_UOV_VBYTES];
    uint32_t ok = 0U;
    int      counter;

    hydro_internal_memcpy(csig, sk, HYDRO_HEADERBYTES);
    hydro_random_buf(rnd, sizeof rnd);
    hydro_internal_uov_salt(&csig[HYDRO_INTERNAL_UOV_SIG_SALT], rnd, sk, msg_digest);
    hydro_internal_uov_target(y, sk, &sk[HYDRO_INTERNAL_UOV_SK_DIGEST], msg_digest,
                              &csig[HYDRO_INTERNAL_UOV_SIG_SALT]);
    HYDRO_INTERNAL_UOV_FAULT(HYDRO_INTERNAL_UOV_FAULT_Y, y[0]);
    for (counter = 0; counter < HYDRO_INTERNAL_UOV_MAX_ATTEMPTS; counter++) {
        hydro_internal_uov_vinegar(v, sk, msg_digest, &csig[HYDRO_INTERNAL_UOV_SIG_SALT],
                                   (uint8_t) counter);
        HYDRO_INTERNAL_UOV_FAULT(HYDRO_INTERNAL_UOV_FAULT_V, v[0]);
#ifndef HYDRO_NO_UOV_EXPANDED
        if (o_p1_s != NULL) {
            ok = hydro_internal_uov_attempt_expanded(&csig[HYDRO_INTERNAL_UOV_SIG_W], y, v, o_p1_s);
        } else {
            ok = hydro_internal_uov_attempt(&csig[HYDRO_INTERNAL_UOV_SIG_W], y, v,
                                            &sk[HYDRO_INTERNAL_UOV_SK_SEED]);
        }
#else
        (void) o_p1_s;
        ok = hydro_internal_uov_attempt(&csig[HYDRO_INTERNAL_UOV_SIG_W], y, v,
                                        &sk[HYDRO_INTERNAL_UOV_SK_SEED]);
#endif
        /* The number of attempts doesn't say anything about the key. */
        if (hydro_internal_verdict(ok)) {
            break;
        }
    }
    hydro_internal_wipe(v, sizeof v);

    return counter < HYDRO_INTERNAL_UOV_MAX_ATTEMPTS ? counter : -1;
}

/*
 * If a bit is flipped while a signature is made, that signature can leak the secret key.
 * So everything is computed again here.
 */
static HYDRO_INTERNAL_NOINLINE uint32_t
hydro_internal_uov_check(const uint8_t csig[HYDRO_SIGN_BYTES],
                         const uint8_t sk[HYDRO_SIGN_SECRETKEYBYTES],
                         const uint8_t msg_digest[HYDRO_INTERNAL_UOV_MSGDIGESTBYTES],
                         uint8_t       counter)
{
    const uint32_t zero = hydro_internal_optblocker;
    const uint8_t            *w = &csig[HYDRO_INTERNAL_UOV_SIG_W];
    uint8_t                   pk_seed[HYDRO_INTERNAL_UOV_PKSEEDBYTES];
    uint8_t                   o[HYDRO_INTERNAL_UOV_OBYTES];
    uint8_t                   v[HYDRO_INTERNAL_UOV_VBYTES];
    uint8_t                   y[HYDRO_INTERNAL_GFVEC_BYTES];
    uint8_t                   target[HYDRO_INTERNAL_GFVEC_BYTES];
    uint8_t                   u[HYDRO_INTERNAL_UOV_VBYTES]; /* O * oil */
    uint8_t                   x[HYDRO_INTERNAL_UOV_WBYTES]; /* vinegar || oil */
    hydro_internal_uov_reader reader;
    hydro_internal_gfsum      total;
    hydro_internal_gfsum      sum_w;
    hydro_internal_gfsum      sum_x;
    hydro_internal_gfvec      entry;
    size_t                    row, col;
    uint32_t                  ok;

    hydro_internal_uov_expand_seed(pk_seed, o, &sk[HYDRO_INTERNAL_UOV_SK_SEED]);
    hydro_internal_memset(u, 0, sizeof u);
    hydro_internal_uov_add_o_times(u, o, &w[HYDRO_INTERNAL_UOV_VBYTES]);
    hydro_internal_wipe(o, sizeof o);
    hydro_internal_memcpy(x, w, sizeof x);
    hydro_internal_xor(x, u, sizeof u);
    hydro_internal_uov_vinegar(v, sk, msg_digest, &csig[HYDRO_INTERNAL_UOV_SIG_SALT], counter);
    ok = hydro_internal_ct_equal(x, v, sizeof v);

    /* x^T * P1 * w + u^T * P1 * x = x^T * P1 * x + ((P1 + P1^T) * x)^T * u */
    hydro_internal_gfsum_init(&total);
    hydro_internal_uov_reader_start(&reader, pk_seed, 0);
    for (row = 0; row < HYDRO_INTERNAL_UOV_V; row++) {
        hydro_internal_gfsum_init(&sum_w);
        hydro_internal_gfsum_init(&sum_x);
        for (col = row; col < HYDRO_INTERNAL_UOV_V; col++) {
            hydro_internal_uov_reader_next(&reader, &entry);
            hydro_internal_gfsum_add(&sum_w, &entry,
                                     hydro_internal_gf_get(w, HYDRO_INTERNAL_UOV_WBYTES, col),
                                     zero);
            hydro_internal_gfsum_add(&sum_x, &entry,
                                     hydro_internal_gf_get(x, HYDRO_INTERNAL_UOV_WBYTES, col),
                                     zero);
        }
        hydro_internal_gfsum_value(&entry, &sum_w);
        hydro_internal_gfsum_add(&total, &entry,
                                 hydro_internal_gf_get(x, HYDRO_INTERNAL_UOV_WBYTES, row), zero);
        hydro_internal_gfsum_value(&entry, &sum_x);
        hydro_internal_gfsum_add(&total, &entry,
                                 hydro_internal_gf_get(u, HYDRO_INTERNAL_UOV_VBYTES, row), zero);
    }
    for (row = 0; row < HYDRO_INTERNAL_UOV_V; row++) {
        hydro_internal_uov_add_row(&total, &reader, HYDRO_INTERNAL_UOV_O, x, row,
                                   HYDRO_INTERNAL_UOV_V);
    }
    hydro_internal_gfsum_value(&entry, &total);
    hydro_internal_gfvec_store(y, &entry);
    hydro_internal_uov_target(target, sk, &sk[HYDRO_INTERNAL_UOV_SK_DIGEST], msg_digest,
                              &csig[HYDRO_INTERNAL_UOV_SIG_SALT]);
    ok &= hydro_internal_ct_equal(y, target, sizeof y);

    hydro_internal_wipe(v, sizeof v);
    hydro_internal_wipe(u, sizeof u);
    hydro_internal_wipe(x, sizeof x);

    return ok;
}

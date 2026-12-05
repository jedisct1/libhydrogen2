/*
 * Arithmetic in GF(16), with x^4 = x + 1.
 * Vectors have 64 elements of 4 bits. The first one is in the low bits.
 * No branch and no memory access depends on the values.
 */

#define HYDRO_INTERNAL_GFVEC_LANES 4
#define HYDRO_INTERNAL_GFVEC_BYTES 32
#define HYDRO_INTERNAL_GFVEC_ELEMS 64

typedef struct hydro_internal_gfvec {
    uint64_t lanes[HYDRO_INTERNAL_GFVEC_LANES];
} hydro_internal_gfvec;

/* The same vector multiplied by 1, x, x^2 and x^3. */
typedef struct hydro_internal_gfmultiples {
    hydro_internal_gfvec by[4];
} hydro_internal_gfmultiples;

/* A sum of products that is not reduced yet. */
typedef struct hydro_internal_gfsum {
    hydro_internal_gfvec bits[4];
} hydro_internal_gfsum;

/* Every bit of a scalar, repeated 64 times. */
typedef struct hydro_internal_gfmasks {
    uint64_t bits[4];
} hydro_internal_gfmasks;

HYDRO_INTERNAL_INLINE uint32_t
hydro_internal_gf_get(const uint8_t *__counted_by(len) elems, size_t len, size_t i)
{
    (void) len;

    return ((uint32_t) elems[i / 2] >> (4 * (i % 2))) & 0x0fU;
}

HYDRO_INTERNAL_INLINE uint32_t
hydro_internal_gf_mul(uint32_t a, uint32_t b, uint32_t zero)
{
    const uint32_t one     = 1U ^ zero;
    uint32_t       product = 0U;
    uint32_t       carry;
    int            bit;

    for (bit = 0; bit < 4; bit++) {
        product ^= (a << bit) & (0U - (((b ^ zero) >> bit) & one));
    }
    carry = product >> 4;

    return (product ^ carry ^ (carry << 1)) & 0x0fU;
}

HYDRO_INTERNAL_INLINE void
hydro_internal_gf_masks(hydro_internal_gfmasks *masks, uint32_t scalar, uint32_t zero)
{
    const uint32_t one = 1U ^ zero;
    uint32_t       mask;
    int            bit;

    for (bit = 0; bit < 4; bit++) {
        mask             = 0U - (((scalar ^ zero) >> bit) & one);
        masks->bits[bit] = (uint64_t) mask << 32 | mask;
    }
}

HYDRO_INTERNAL_INLINE void
hydro_internal_gfvec_load(hydro_internal_gfvec *v, const uint8_t in[HYDRO_INTERNAL_GFVEC_BYTES])
{
#if HYDRO_INTERNAL_LITTLE_ENDIAN
    hydro_internal_memcpy(hydro_internal_out(v->lanes, sizeof v->lanes), in, sizeof v->lanes);
#else
    int i;

    for (i = 0; i < HYDRO_INTERNAL_GFVEC_LANES; i++) {
        v->lanes[i] = hydro_internal_load64_le(&in[8 * i]);
    }
#endif
}

HYDRO_INTERNAL_INLINE void
hydro_internal_gfvec_store(uint8_t out[HYDRO_INTERNAL_GFVEC_BYTES], const hydro_internal_gfvec *v)
{
#if HYDRO_INTERNAL_LITTLE_ENDIAN
    hydro_internal_memcpy(out, hydro_internal_in(v->lanes, sizeof v->lanes), sizeof v->lanes);
#else
    int i;

    for (i = 0; i < HYDRO_INTERNAL_GFVEC_LANES; i++) {
        hydro_internal_store64_le(&out[8 * i], v->lanes[i]);
    }
#endif
}

HYDRO_INTERNAL_INLINE uint32_t
hydro_internal_gfvec_get(const hydro_internal_gfvec *v, size_t i)
{
    return (uint32_t) (v->lanes[i / 16] >> (4 * (i % 16))) & 0x0fU;
}

HYDRO_INTERNAL_INLINE void
hydro_internal_gfvec_zero(hydro_internal_gfvec *v)
{
    int i;

    for (i = 0; i < HYDRO_INTERNAL_GFVEC_LANES; i++) {
        v->lanes[i] = 0;
    }
}

HYDRO_INTERNAL_INLINE uint64_t
hydro_internal_gf_lane_times_x(uint64_t lane)
{
    const uint64_t high = (lane >> 3) & UINT64_C(0x1111111111111111);

    return ((lane & UINT64_C(0x7777777777777777)) << 1) ^ high ^ (high << 1);
}

HYDRO_INTERNAL_INLINE void
hydro_internal_gf_multiples(hydro_internal_gfmultiples *m, const hydro_internal_gfvec *v)
{
    int bit, i;

    m->by[0] = *v;
    for (bit = 1; bit < 4; bit++) {
        for (i = 0; i < HYDRO_INTERNAL_GFVEC_LANES; i++) {
            m->by[bit].lanes[i] = hydro_internal_gf_lane_times_x(m->by[bit - 1].lanes[i]);
        }
    }
}

HYDRO_INTERNAL_INLINE uint64_t
hydro_internal_gf_lane_mul(uint64_t lane, const hydro_internal_gfmasks *scalar)
{
    uint64_t product = lane & scalar->bits[3];

    product = hydro_internal_gf_lane_times_x(product) ^ (lane & scalar->bits[2]);
    product = hydro_internal_gf_lane_times_x(product) ^ (lane & scalar->bits[1]);

    return hydro_internal_gf_lane_times_x(product) ^ (lane & scalar->bits[0]);
}

/*
 * There are several ways to compute v += a * scalar.
 * The fastest one depends on what doesn't change between two calls.
 * `zero` is hydro_internal_optblocker, read by the caller.
 */

/* When `a` doesn't change. */
HYDRO_INTERNAL_INLINE void
hydro_internal_gfvec_add_multiple(hydro_internal_gfvec             *v,
                                  const hydro_internal_gfmultiples *a, uint32_t scalar,
                                  uint32_t zero)
{
    hydro_internal_gfmasks masks;
    int                    i;

    hydro_internal_gf_masks(&masks, scalar, zero);
    for (i = 0; i < HYDRO_INTERNAL_GFVEC_LANES; i++) {
        v->lanes[i] ^= (a->by[0].lanes[i] & masks.bits[0]) ^ (a->by[1].lanes[i] & masks.bits[1]) ^
                       (a->by[2].lanes[i] & masks.bits[2]) ^ (a->by[3].lanes[i] & masks.bits[3]);
    }
}

/* When `a` doesn't change. */
HYDRO_INTERNAL_INLINE void
hydro_internal_gfvec_add_multiple_to(uint8_t                           bytes[HYDRO_INTERNAL_GFVEC_BYTES],
                                     const hydro_internal_gfmultiples *a, uint32_t scalar,
                                     uint32_t zero)
{
    hydro_internal_gfvec v;

    hydro_internal_gfvec_load(&v, bytes);
    hydro_internal_gfvec_add_multiple(&v, a, scalar, zero);
    hydro_internal_gfvec_store(bytes, &v);
}

/* When the scalar doesn't change. */
HYDRO_INTERNAL_INLINE void
hydro_internal_gfvec_add_scaled(hydro_internal_gfvec *v, const hydro_internal_gfvec *a,
                                const hydro_internal_gfmasks *scalar)
{
    int i;

    for (i = 0; i < HYDRO_INTERNAL_GFVEC_LANES; i++) {
        v->lanes[i] ^= hydro_internal_gf_lane_mul(a->lanes[i], scalar);
    }
}

/* When only the sum doesn't change. */
HYDRO_INTERNAL_INLINE void
hydro_internal_gfsum_add(hydro_internal_gfsum *sum, const hydro_internal_gfvec *a, uint32_t scalar,
                         uint32_t zero)
{
    hydro_internal_gfmasks masks;
    int                    bit, i;

    hydro_internal_gf_masks(&masks, scalar, zero);
    for (bit = 0; bit < 4; bit++) {
        for (i = 0; i < HYDRO_INTERNAL_GFVEC_LANES; i++) {
            sum->bits[bit].lanes[i] ^= a->lanes[i] & masks.bits[bit];
        }
    }
}

HYDRO_INTERNAL_INLINE void
hydro_internal_gfsum_init(hydro_internal_gfsum *sum)
{
    int bit;

    for (bit = 0; bit < 4; bit++) {
        hydro_internal_gfvec_zero(&sum->bits[bit]);
    }
}

HYDRO_INTERNAL_INLINE void
hydro_internal_gfsum_value(hydro_internal_gfvec *v, const hydro_internal_gfsum *sum)
{
    uint64_t lane;
    int      i;

    for (i = 0; i < HYDRO_INTERNAL_GFVEC_LANES; i++) {
        lane        = sum->bits[3].lanes[i];
        lane        = hydro_internal_gf_lane_times_x(lane) ^ sum->bits[2].lanes[i];
        lane        = hydro_internal_gf_lane_times_x(lane) ^ sum->bits[1].lanes[i];
        lane        = hydro_internal_gf_lane_times_x(lane) ^ sum->bits[0].lanes[i];
        v->lanes[i] = lane;
    }
}

static void
hydro_internal_gf_transpose(hydro_internal_gfvec m[HYDRO_INTERNAL_GFVEC_ELEMS])
{
    uint64_t diff;
    size_t   i, j;

    for (i = 1; i < HYDRO_INTERNAL_GFVEC_ELEMS; i++) {
        for (j = 0; j < i; j++) {
            diff = hydro_internal_gfvec_get(&m[i], j) ^ hydro_internal_gfvec_get(&m[j], i);
            m[i].lanes[j / 16] ^= diff << (4 * (j % 16));
            m[j].lanes[i / 16] ^= diff << (4 * (i % 16));
        }
    }
}

/*
 * Solves m * x = b. `x` contains `b` before the call, and `m` is modified.
 * Returns 0 if there isn't exactly one solution, 1 otherwise.
 */
static uint32_t
hydro_internal_gf_solve(uint8_t              x[HYDRO_INTERNAL_GFVEC_ELEMS],
                        hydro_internal_gfvec m[HYDRO_INTERNAL_GFVEC_ELEMS])
{
    const uint32_t             zero = hydro_internal_optblocker;
    hydro_internal_gfmultiples pivot_row;
    uint32_t                   ok = 1U;
    uint32_t                   is_zero;
    uint32_t                   scale;
    uint32_t                   p2, p4;
    size_t                     i, k;
    int                        lane;

    for (k = 0; k < HYDRO_INTERNAL_GFVEC_ELEMS; k++) {
        /* All the rows below are read, but they are only added while the pivot is zero. */
        for (i = k + 1; i < HYDRO_INTERNAL_GFVEC_ELEMS; i++) {
            is_zero = ~hydro_internal_ct_nonzero_mask(hydro_internal_gfvec_get(&m[k], k), zero);
            for (lane = 0; lane < HYDRO_INTERNAL_GFVEC_LANES; lane++) {
                m[k].lanes[lane] ^= m[i].lanes[lane] & ((uint64_t) is_zero << 32 | is_zero);
            }
            x[k] = (uint8_t) (x[k] ^ (x[i] & is_zero));
        }
        /* The inverse is the 14th power, which is 0 for 0. */
        scale = hydro_internal_gfvec_get(&m[k], k);
        p2    = hydro_internal_gf_mul(scale, scale, zero);
        p4    = hydro_internal_gf_mul(p2, p2, zero);
        scale = hydro_internal_gf_mul(hydro_internal_gf_mul(p2, p4, zero),
                                      hydro_internal_gf_mul(p4, p4, zero), zero);
        ok &= hydro_internal_ct_nonzero_mask(scale, zero);

        /* Adding the row multiplied by (scale + 1) is the same as multiplying it by `scale`. */
        hydro_internal_gf_multiples(&pivot_row, &m[k]);
        hydro_internal_gfvec_add_multiple(&m[k], &pivot_row, scale ^ 1U, zero);
        x[k] = (uint8_t) hydro_internal_gf_mul(x[k], scale, zero);

        hydro_internal_gf_multiples(&pivot_row, &m[k]);
        for (i = k + 1; i < HYDRO_INTERNAL_GFVEC_ELEMS; i++) {
            scale = hydro_internal_gfvec_get(&m[i], k);
            hydro_internal_gfvec_add_multiple(&m[i], &pivot_row, scale, zero);
            x[i] = (uint8_t) (x[i] ^ hydro_internal_gf_mul(x[k], scale, zero));
        }
    }
    for (k = HYDRO_INTERNAL_GFVEC_ELEMS - 1; k > 0; k--) {
        for (i = 0; i < k; i++) {
            x[i] = (uint8_t) (x[i] ^
                              hydro_internal_gf_mul(x[k], hydro_internal_gfvec_get(&m[i], k),
                                                    zero));
        }
    }

    return ok;
}

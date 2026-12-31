/*
 * The DRBG is a session, with a ratchet after every draw.
 *
 * For every platform, random/ has a hydro_internal_entropy() function. It gets 32 bytes and returns 0, or -1 if it failed.
 * HYDRO_INTERNAL_RNG_AUTO_RESEED is 1 if that function is fast and always works.
 */

#include "random/platform.h"

typedef struct hydro_internal_rng {
    hydro_session session;
    uint64_t      counter;
#if HYDRO_INTERNAL_POSIX
    pid_t seeded_pid;
#endif
    uint8_t initialized;
} hydro_internal_rng;

__unsafe static hydro_internal_rng hydro_internal_rng_global;

static hydro_internal_rng *_Static
hydro_internal_rng_get(void)
{
    return &hydro_internal_rng_global;
}

static void
hydro_internal_rng_setup(hydro_internal_rng *rng, const uint8_t seed[HYDRO_SEEDBYTES])
{
    hydro_internal_labeled_setup(rng->session.st, seed, "hydrorng", HYDRO_INTERNAL_TRAILER_INIT);
    hydro_internal_session_start(&rng->session, true);
    rng->counter     = 0;
    rng->initialized = 1;
#if HYDRO_INTERNAL_POSIX
    rng->seeded_pid = getpid();
#endif
}

static void
hydro_internal_rng_mix(hydro_internal_rng *rng, const uint8_t *__counted_by(len) in, size_t len)
{
    hydro_internal_deck_absorb(rng->session.st, in, len, HYDRO_INTERNAL_TRAILER_AD_ONLY);
    hydro_session_ratchet(&rng->session);
}

static int
hydro_internal_rng_reseed(hydro_internal_rng *rng)
{
#if HYDRO_INTERNAL_RNG_HAS_SOURCE
    const uint8_t zeros[HYDRO_SEEDBYTES] = { 0 };
    uint8_t       seed[HYDRO_SEEDBYTES]  = { 0 };
    int           ret;

    ret = hydro_internal_entropy(seed);
    if (ret == 0 && hydro_internal_ct_equal(seed, zeros, sizeof seed) == 1U) {
        ret = -1;
    }
    if (ret != 0) {
        HYDRO_INTERNAL_WIPE_OBJECT(rng);
    } else if (rng->initialized == 1) {
        hydro_internal_rng_mix(rng, seed, sizeof seed);
        rng->counter = 0;
    } else {
        hydro_internal_rng_setup(rng, seed);
    }
    hydro_internal_wipe(seed, sizeof seed);

    return ret;
#else
    (void) rng;

    return -1;
#endif
}

/* After a fork(), the child forgets the state of its parent. */
static hydro_internal_rng *_Static
hydro_internal_rng_acquire(void)
{
    hydro_internal_rng *_Static rng = hydro_internal_rng_get();

    HYDRO_INTERNAL_RNG_LOCK();
#if HYDRO_INTERNAL_POSIX
    if (rng->initialized == 1 && rng->seeded_pid != getpid()) {
        HYDRO_INTERNAL_WIPE_OBJECT(rng);
    }
#endif
    return rng;
}

static void
hydro_internal_rng_require_seed(hydro_internal_rng *rng)
{
    if (rng->initialized == 1) {
        return;
    }
#if HYDRO_INTERNAL_RNG_HAS_SOURCE
    if (hydro_internal_rng_reseed(rng) != 0) {
        hydro_internal_abort();
    }
#else
    HYDRO_INTERNAL_MISUSE_ABORT(BAD_STATE);
#endif
}

static void
hydro_internal_rng_draw(hydro_internal_rng *rng, uint8_t *__counted_by(len) out, size_t len)
{
    uint8_t block[8];

    hydro_internal_rng_require_seed(rng);
#if HYDRO_INTERNAL_RNG_AUTO_RESEED
    if (rng->counter >= (uint64_t) 1 << 32 && hydro_internal_rng_reseed(rng) != 0) {
        hydro_internal_abort();
    }
#endif
    hydro_internal_store64_le(block, rng->counter);
    hydro_session_absorb(&rng->session, block, sizeof block);
    if (hydro_session_squeeze(&rng->session, out, len) != 0) {
        hydro_internal_abort();
    }
    hydro_session_ratchet(&rng->session);
    if (rng->counter < UINT64_MAX) {
        rng->counter++;
    } else {
        hydro_internal_copy_label(block, "rng_epoc");
        hydro_internal_rng_mix(rng, block, sizeof block);
        rng->counter = 0;
    }
}

static uint32_t
hydro_internal_rng_u32(hydro_internal_rng *rng)
{
    uint8_t raw[4];

    hydro_internal_rng_draw(rng, raw, sizeof raw);

    return hydro_internal_load32_le(raw);
}

int
hydro_init(void)
{
    hydro_internal_rng *rng = hydro_internal_rng_acquire();
    int                 ret = 0;

    if (rng->initialized != 1) {
        ret = hydro_internal_rng_reseed(rng);
    }
    HYDRO_INTERNAL_RNG_UNLOCK();

    return ret;
}

uint32_t
hydro_random_u32(void)
{
    uint32_t r;

    r = hydro_internal_rng_u32(hydro_internal_rng_acquire());
    HYDRO_INTERNAL_RNG_UNLOCK();

    return r;
}

uint32_t
hydro_random_uniform(uint32_t upper_bound)
{
    hydro_internal_rng *rng;
    uint32_t            min;
    uint32_t            r;

    if (upper_bound < 2U) {
        return 0U;
    }
    min = (uint32_t) (UINT32_MAX - upper_bound + 1U) % upper_bound; /* 2^32 mod upper_bound */
    rng = hydro_internal_rng_acquire();
    do {
        r = hydro_internal_rng_u32(rng);
    } while (r < min);
    HYDRO_INTERNAL_RNG_UNLOCK();

    return r % upper_bound;
}

void
hydro_random_buf(void *out, size_t out_len)
{
    hydro_internal_rng *rng;

    if (out_len == 0) {
        return;
    }
    if (out == NULL) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    rng = hydro_internal_rng_acquire();
    hydro_internal_rng_draw(rng, hydro_internal_out(out, out_len), out_len);
    HYDRO_INTERNAL_RNG_UNLOCK();
}

void
hydro_random_buf_deterministic(void *out, size_t out_len,
                               const uint8_t seed[HYDRO_SEEDBYTES])
{
    uint64_t st[25];

    if (seed == NULL || (out == NULL && out_len > 0)) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    hydro_internal_labeled_setup(st, seed, "hydrdet_", HYDRO_INTERNAL_TRAILER_INIT);
    hydro_internal_deck_squeeze_final(st, hydro_internal_out(out, out_len), out_len);
}

void
hydro_random_inject_entropy(const void *entropy, size_t entropy_len)
{
    hydro_internal_rng *rng;
    const uint8_t      *in;

    if (entropy == NULL && entropy_len > 0) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    in  = hydro_internal_in(entropy, entropy_len);
    rng = hydro_internal_rng_acquire();
#if !HYDRO_INTERNAL_RNG_HAS_SOURCE
    if (rng->initialized != 1) {
        if (entropy_len < HYDRO_SEEDBYTES) {
            HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
        }
        hydro_internal_rng_setup(rng, in);
        in += HYDRO_SEEDBYTES;
        entropy_len -= HYDRO_SEEDBYTES;
        if (entropy_len == 0) {
            hydro_session_ratchet(&rng->session);
        }
    }
#endif
    hydro_internal_rng_require_seed(rng);
    if (entropy_len > 0) {
        hydro_internal_rng_mix(rng, in, entropy_len);
    }
    HYDRO_INTERNAL_RNG_UNLOCK();
}

void
hydro_random_ratchet(void)
{
    hydro_internal_rng *rng = hydro_internal_rng_acquire();

    hydro_internal_rng_require_seed(rng);
    hydro_session_ratchet(&rng->session);
    HYDRO_INTERNAL_RNG_UNLOCK();
}

void
hydro_random_reseed(void)
{
#if HYDRO_INTERNAL_RNG_HAS_SOURCE
    if (hydro_internal_rng_reseed(hydro_internal_rng_acquire()) != 0) {
        hydro_internal_abort();
    }
    HYDRO_INTERNAL_RNG_UNLOCK();
#else
    HYDRO_INTERNAL_MISUSE_ABORT(BAD_STATE);
#endif
}

#ifdef HYDRO_TEST_HOOKS
void
hydro_internal_test_rng_set_counter(uint64_t counter)
{
    hydro_internal_rng_global.counter = counter;
}

void
hydro_internal_test_rng_reset(void)
{
    HYDRO_INTERNAL_WIPE_OBJECT(hydro_internal_rng_get());
}
#endif

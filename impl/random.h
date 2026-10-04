/*
 * The DRBG is a session, with a ratchet after every draw.
 *
 * For every platform, random/ has a hydro_internal_entropy() function. It gets 32 bytes and returns 0, or -1 if it failed.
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

static hydro_internal_rng hydro_internal_rng_global;

static hydro_internal_rng *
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
hydro_internal_rng_mix(hydro_internal_rng *rng, const uint8_t *in, size_t len)
{
    hydro_internal_deck_absorb(rng->session.st, in, len, HYDRO_INTERNAL_TRAILER_AD_ONLY);
    hydro_session_ratchet(&rng->session);
}

static int
hydro_internal_rng_reseed(hydro_internal_rng *rng)
{
#if HYDRO_INTERNAL_RNG_HAS_SOURCE
    uint8_t seed[HYDRO_SEEDBYTES];
    int     ret;

    ret = hydro_internal_entropy(seed);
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
static hydro_internal_rng *
hydro_internal_rng_acquire(void)
{
    hydro_internal_rng *rng = hydro_internal_rng_get();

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
hydro_internal_rng_draw(hydro_internal_rng *rng, uint8_t *out, size_t len)
{
    uint8_t block[8];

    hydro_internal_rng_require_seed(rng);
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

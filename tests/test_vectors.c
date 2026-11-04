/*
 * Replays the vectors of the suite of this build, tests/vectors/suiteNN.h, with the public API.
 * suiteNN.txt has the same data, and lists the calls of every scenario.
 */

#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "hydrogen.h"
#if HYDRO_SUITE_ID == 0x01
#include "vectors/suite01.h"
#endif

#define MAX_INPUTBYTES 73729

#define COUNT(ARRAY) (sizeof(ARRAY) / sizeof *(ARRAY))

#define VECTOR(SCENARIO, NAME) vec_##SCENARIO##_##NAME, sizeof vec_##SCENARIO##_##NAME

void       hydro_internal_test_rng_reset(void);

enum { WITHOUT_KEY, WITH_KEY };

typedef struct scenario {
    const char *name;
    void (*replay)(void);
    int variant;
} scenario;

static const scenario *current;

static uint8_t pattern_bytes[MAX_INPUTBYTES];
static uint8_t adpat_bytes[MAX_INPUTBYTES];

static const uint8_t *
pattern(size_t len)
{
    return len == 0 ? NULL : pattern_bytes;
}

static void
seed_drbg(const uint8_t seed[HYDRO_SEEDBYTES])
{
    hydro_internal_test_rng_reset();
    hydro_random_inject_entropy(seed, HYDRO_SEEDBYTES);
}

static void
replay_keygen_deterministic(void)
{
    uint8_t key[HYDRO_KEYBYTES];

    hydro_keygen_deterministic(key, vec_keygen_deterministic_seed_a);
    CHECK(memcmp(key, VECTOR(keygen_deterministic, key_a)) == 0);
    hydro_keygen_deterministic(key, vec_keygen_deterministic_seed_b);
    CHECK(memcmp(key, VECTOR(keygen_deterministic, key_b)) == 0);
}

static void
replay_keygen_random(void)
{
    uint8_t key[HYDRO_KEYBYTES];

    seed_drbg(vec_keygen_random_drbg_seed);
    hydro_keygen(key);
    CHECK(memcmp(key, VECTOR(keygen_random, key)) == 0);
}

typedef struct output {
    size_t         len;
    const uint8_t *out;
} output;

#define OUTPUT_FOR(SCENARIO, N) { N, vec_##SCENARIO##_out_##N }

static void
replay_hash(void)
{
#define HASH_VECTORS(SCENARIO)                                                            \
    {                                                                                     \
        OUTPUT_FOR(SCENARIO, 0), OUTPUT_FOR(SCENARIO, 1), OUTPUT_FOR(SCENARIO, 127),      \
            OUTPUT_FOR(SCENARIO, 128), OUTPUT_FOR(SCENARIO, 129),                         \
            OUTPUT_FOR(SCENARIO, 8191), OUTPUT_FOR(SCENARIO, 8192),                       \
            OUTPUT_FOR(SCENARIO, 8193), OUTPUT_FOR(SCENARIO, 16384),                      \
            OUTPUT_FOR(SCENARIO, 16385), OUTPUT_FOR(SCENARIO, 24576),                     \
            OUTPUT_FOR(SCENARIO, 24577), OUTPUT_FOR(SCENARIO, 25000),                     \
            OUTPUT_FOR(SCENARIO, 73729)                                                   \
    }
    static const output vectors[2][14] = { HASH_VECTORS(hash_unkeyed), HASH_VECTORS(hash_keyed) };
    static const size_t chunk_sizes[]  = { 1, 127, 128, 8192, 8193, 24576 };
    const uint8_t      *key            = current->variant == WITH_KEY ? vec_hash_keyed_key : NULL;
    const output       *v;
    hydro_hash_state    state;
    uint8_t             out[300];
    size_t              i, j, pos, n;

    for (i = 0; i < COUNT(vectors[0]); i++) {
        v = &vectors[current->variant][i];
        CHECK_AT(hydro_hash_hash(out, sizeof out, pattern(v->len), v->len, "hashtest", key) == 0,
                 v->len);
        CHECK_AT(memcmp(out, v->out, sizeof out) == 0, v->len);
        for (j = 0; j < COUNT(chunk_sizes); j++) {
            memset(out, 0, sizeof out);
            CHECK(hydro_hash_init(&state, "hashtest", key) == 0);
            for (pos = 0; pos < v->len; pos += n) {
                n = v->len - pos < chunk_sizes[j] ? v->len - pos : chunk_sizes[j];
                CHECK(hydro_hash_update(&state, &pattern_bytes[pos], n) == 0);
            }
            CHECK(hydro_hash_final(&state, out, sizeof out) == 0);
            CHECK_AT(memcmp(out, v->out, sizeof out) == 0, 100000 * chunk_sizes[j] + v->len);
        }
    }
}

static const scenario scenarios[] = {
    { "keygen_deterministic", replay_keygen_deterministic, 0 },
    { "keygen_random", replay_keygen_random, 0 },
    { "hash_unkeyed", replay_hash, WITHOUT_KEY },
    { "hash_keyed", replay_hash, WITH_KEY },
};

static void
report_abort(int sig)
{
    (void) sig;
    printf("the library aborted in %s\n", current->name);
    fflush(stdout);
}

int
main(void)
{
    int    failures_before;
    size_t i;

    for (i = 0; i < MAX_INPUTBYTES; i++) {
        pattern_bytes[i] = (uint8_t) (i * 7 + (i >> 8));
        adpat_bytes[i]   = (uint8_t) (i * 13 + 5 + (i >> 8));
    }
    signal(SIGABRT, report_abort);
    for (i = 0; i < COUNT(scenarios); i++) {
        current = &scenarios[i];
        /* Without a seed, the library aborts if a scenario draws something when it shouldn't. */
        hydro_internal_test_rng_reset();
        failures_before = failures;
        current->replay();
        if (failures != failures_before) {
            printf("  in %s\n", current->name);
        }
    }
    return report("test_vectors");
}

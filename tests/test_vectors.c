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

static const uint8_t *
adpat(size_t len)
{
    return len == 0 ? NULL : adpat_bytes;
}

static void
seed_drbg(const uint8_t seed[HYDRO_SEEDBYTES])
{
    hydro_internal_test_rng_reset();
    hydro_random_inject_entropy(seed, HYDRO_SEEDBYTES);
}

static bool
squeezes(hydro_session *session, const uint8_t *expected, size_t len)
{
    uint8_t out[1024] = { 0 };

    return hydro_session_squeeze(session, out, len) == 0 && memcmp(out, expected, len) == 0;
}

static bool
encrypts_to(hydro_session *session, size_t adlen, const uint8_t *c, size_t clen)
{
    const size_t mlen      = clen - HYDRO_TAGBYTES;
    uint8_t      out[1024] = { 0 };

    return hydro_session_encrypt(session, out, sizeof out, pattern(mlen), mlen, adpat(adlen),
                                 adlen) == 0 &&
           memcmp(out, c, clen) == 0;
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

static void
replay_session_deterministic(void)
{
    hydro_session st;
    uint8_t       c[10 + HYDRO_TAGBYTES];

    hydro_session_init_deterministic(&st, "det_sess");
    CHECK(squeezes(&st, VECTOR(session_deterministic, out0)));
    hydro_session_absorb(&st, pattern(10), 10);
    CHECK(squeezes(&st, VECTOR(session_deterministic, out1)));
    hydro_session_ratchet(&st);
    CHECK(squeezes(&st, VECTOR(session_deterministic, out2)));
    CHECK(hydro_session_encrypt(&st, c, sizeof c, pattern(10), 10, NULL, 0) == -1);
}

static void
replay_session_key_only(void)
{
    hydro_session st;

    CHECK(hydro_session_init_key(&st, "key_only", vec_session_key_only_key) == 0);
    CHECK(squeezes(&st, VECTOR(session_key_only, out0)));
    CHECK(encrypts_to(&st, 7, VECTOR(session_key_only, c)));
    CHECK(squeezes(&st, VECTOR(session_key_only, out1)));
}

static void
replay_session_auto_nonce(void)
{
    hydro_session tx;
    hydro_session rx;
    uint8_t       header[HYDRO_SESSION_HEADERBYTES];
    uint8_t       keys[2 * HYDRO_KEYBYTES];

    seed_drbg(vec_session_auto_nonce_drbg_seed);
    CHECK(hydro_session_init(&tx, header, "auto_non", vec_session_auto_nonce_key) == 0);
    CHECK(memcmp(header, VECTOR(session_auto_nonce, header)) == 0);
    CHECK(squeezes(&tx, VECTOR(session_auto_nonce, out0)));
    CHECK(encrypts_to(&tx, 7, VECTOR(session_auto_nonce, c)));

    CHECK(hydro_session_open(&rx, header, sizeof header, "auto_non", vec_session_auto_nonce_key) ==
          0);
    CHECK(squeezes(&rx, VECTOR(session_auto_nonce, out0)));

    memcpy(keys, vec_session_auto_nonce_other_key, HYDRO_KEYBYTES);
    memcpy(&keys[HYDRO_KEYBYTES], vec_session_auto_nonce_key, HYDRO_KEYBYTES);
    CHECK(hydro_session_open_keyring(&rx, header, sizeof header, "auto_non", keys, 2) == 0);
    CHECK(squeezes(&rx, VECTOR(session_auto_nonce, out0)));
}

static void
replay_session_explicit_nonce(void)
{
#define EXPLICIT_NONCE(N) \
    { N, vec_session_explicit_nonce_out_##N, vec_session_explicit_nonce_c_##N }
    static const struct {
        size_t         nonce_len;
        const uint8_t *out;
        const uint8_t *c;
    } vectors[] = {
        EXPLICIT_NONCE(0),
        EXPLICIT_NONCE(8),
        EXPLICIT_NONCE(24),
        EXPLICIT_NONCE(8193),
    };
    hydro_session st;
    size_t        n;
    size_t        i;

    for (i = 0; i < COUNT(vectors); i++) {
        n = vectors[i].nonce_len;
        CHECK_AT(hydro_session_init_with_nonce(&st, "with_non", vec_session_explicit_nonce_key,
                                               pattern(n), n) == 0,
                 n);
        CHECK_AT(squeezes(&st, vectors[i].out, 32), n);
        CHECK_AT(encrypts_to(&st, 7, vectors[i].c, 33 + HYDRO_TAGBYTES), n);
    }
}

typedef struct output {
    size_t         len;
    const uint8_t *out;
} output;

#define OUTPUT_FOR(SCENARIO, N) { N, vec_##SCENARIO##_out_##N }

static void
replay_session_absorb_squeeze(void)
{
    static const output vectors[] = {
        OUTPUT_FOR(session_absorb_squeeze, 0),    OUTPUT_FOR(session_absorb_squeeze, 1),
        OUTPUT_FOR(session_absorb_squeeze, 127),  OUTPUT_FOR(session_absorb_squeeze, 128),
        OUTPUT_FOR(session_absorb_squeeze, 129),  OUTPUT_FOR(session_absorb_squeeze, 8192),
        OUTPUT_FOR(session_absorb_squeeze, 8193), OUTPUT_FOR(session_absorb_squeeze, 25000),
    };
    /* Squeezing starts at offset T, so together the first four reach the end of the first block. */
    static const size_t splits[] = { 1, 15, 111 - HYDRO_TAGBYTES, 1, 16, 128, 200, 300 };
    hydro_session       st;
    uint8_t             out[772 - HYDRO_TAGBYTES];
    size_t              n;
    size_t              pos;
    size_t              i;
    size_t              j;

    hydro_session_init_deterministic(&st, "absorb__");
    for (i = 0; i < COUNT(vectors); i++) {
        n = vectors[i].len;
        hydro_session_absorb(&st, pattern(n), n);
        for (pos = 0, j = 0; j < COUNT(splits); j++) {
            CHECK_AT(hydro_session_squeeze(&st, &out[pos], splits[j]) == 0, n);
            pos += splits[j];
        }
        CHECK_AT(memcmp(out, vectors[i].out, sizeof out) == 0, n);
    }
}

static void
replay_session_ratchet(void)
{
    hydro_session st;

    CHECK(hydro_session_init_key(&st, "ratchet_", vec_session_ratchet_key) == 0);
    CHECK(encrypts_to(&st, 0, VECTOR(session_ratchet, c0)));
    hydro_session_ratchet(&st);
    CHECK(squeezes(&st, VECTOR(session_ratchet, out)));
    CHECK(encrypts_to(&st, 0, VECTOR(session_ratchet, c1)));
    hydro_session_ratchet(&st);
    hydro_session_ratchet(&st);
    CHECK(encrypts_to(&st, 0, VECTOR(session_ratchet, c2)));
}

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
    { "session_deterministic", replay_session_deterministic, 0 },
    { "session_key_only", replay_session_key_only, 0 },
    { "session_auto_nonce", replay_session_auto_nonce, 0 },
    { "session_explicit_nonce", replay_session_explicit_nonce, 0 },
    { "session_absorb_squeeze", replay_session_absorb_squeeze, 0 },
    { "session_ratchet", replay_session_ratchet, 0 },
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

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
#elif HYDRO_SUITE_ID == 0x02
#include "vectors/suite02.h"
#elif HYDRO_SUITE_ID == 0x03
#include "vectors/suite03.h"
#else
#include "vectors/suite04.h"
#endif

#define MAX_INPUTBYTES 73729

#define COUNT(ARRAY) (sizeof(ARRAY) / sizeof *(ARRAY))

#define VECTOR(SCENARIO, NAME) vec_##SCENARIO##_##NAME, sizeof vec_##SCENARIO##_##NAME

extern int hydro_internal_test_max_ways;
void       hydro_internal_test_rng_reset(void);

enum { DISJOINT, IN_PLACE, DETACHED };
enum { ORDERED, INDEXED, FINAL };
enum { WITHOUT_KEY, WITH_KEY };
enum { ONE_PEER, KEYRING_MATCH, KEYRING_MISS };
enum { ONE_SHOT, EXPANDED, STREAMING };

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
has_digest(const uint8_t *in, size_t len, const uint8_t expected[32])
{
    uint8_t digest[32];

    return hydro_hash_hash(digest, sizeof digest, in, len, "vectors_", NULL) == 0 &&
           memcmp(digest, expected, sizeof digest) == 0;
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

static bool
decrypts(hydro_session *session, size_t adlen, const uint8_t *c, size_t clen)
{
    const size_t mlen    = clen - HYDRO_TAGBYTES;
    uint8_t      m[1024] = { 0 };

    return hydro_session_decrypt(session, mlen == 0 ? NULL : m, mlen, c, clen, adpat(adlen),
                                 adlen) == 0 &&
           memcmp(m, pattern_bytes, mlen) == 0;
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

/* The message is pattern(mlen), and the associated data is adpat(adlen). */
typedef struct record {
    uint64_t       msg_id;
    size_t         mlen;
    size_t         adlen;
    const uint8_t *c; /* NULL if it's too long to be listed */
    const uint8_t *digest;
    const uint8_t *tag;
} record;

#define LISTED(SCENARIO, I) vec_##SCENARIO##_c##I, NULL, NULL
#define HASHED(SCENARIO, I) NULL, vec_##SCENARIO##_c##I##_digest, vec_##SCENARIO##_c##I##_tag

static bool
is_record(const record *r, const uint8_t *c, size_t clen)
{
    if (r->c != NULL) {
        return memcmp(c, r->c, clen) == 0;
    }
    return has_digest(c, clen, r->digest) &&
           memcmp(&c[clen - HYDRO_TAGBYTES], r->tag, HYDRO_TAGBYTES) == 0;
}

static const uint8_t *
place_message(uint8_t *c, size_t mlen)
{
    if (current->variant == DISJOINT) {
        return pattern(mlen);
    }
    memcpy(c, pattern_bytes, mlen);

    return c;
}

static const uint8_t *
place_ciphertext(uint8_t *m, size_t mlen, const uint8_t *c, size_t clen)
{
    if (current->variant == DISJOINT) {
        /* Messages all start the same way, so what a longer one left here would look right. */
        memset(m, 0, mlen);
        return c;
    }
    memcpy(m, c, clen);

    return m;
}

static int
encrypt_record(hydro_session *session, int order, uint8_t *c, const record *r)
{
    const size_t   clen = r->mlen + HYDRO_TAGBYTES;
    const uint8_t *m   = place_message(c, r->mlen);
    const uint8_t *ad  = adpat(r->adlen);
    uint8_t       *tag = &c[r->mlen];

    if (order == FINAL) {
        return hydro_session_encrypt_final(session, c, clen, m, r->mlen, ad, r->adlen);
    }
    if (current->variant != DETACHED) {
        return order == ORDERED
                   ? hydro_session_encrypt(session, c, clen, m, r->mlen, ad, r->adlen)
                   : hydro_session_encrypt_at(session, c, clen, m, r->mlen, r->msg_id, ad,
                                              r->adlen);
    }
    return order == ORDERED
               ? hydro_session_encrypt_detached(session, c, r->mlen, tag, ad, r->adlen)
               : hydro_session_encrypt_detached_at(session, c, r->mlen, tag, r->msg_id, ad,
                                                   r->adlen);
}

static int
decrypt_record(hydro_session *session, int order, uint8_t *m, const uint8_t *c, const record *r)
{
    const size_t   clen = r->mlen + HYDRO_TAGBYTES;
    const uint8_t *in   = place_ciphertext(m, r->mlen, c, clen);
    const uint8_t *ad   = adpat(r->adlen);
    const uint8_t *tag  = &in[r->mlen];

    if (order == FINAL) {
        return hydro_session_decrypt_final(session, m, r->mlen, in, clen, ad, r->adlen);
    }
    if (current->variant != DETACHED) {
        return order == ORDERED
                   ? hydro_session_decrypt(session, m, r->mlen, in, clen, ad, r->adlen)
                   : hydro_session_decrypt_at(session, m, r->mlen, in, clen, r->msg_id, ad,
                                              r->adlen);
    }
    return order == ORDERED
               ? hydro_session_decrypt_detached(session, m, r->mlen, tag, ad, r->adlen)
               : hydro_session_decrypt_detached_at(session, m, r->mlen, tag, r->msg_id, ad,
                                                   r->adlen);
}

static void
check_records(hydro_session *tx, hydro_session *rx, int order, const record *records, size_t count)
{
    static uint8_t c[MAX_INPUTBYTES + HYDRO_TAGBYTES];
    static uint8_t m[MAX_INPUTBYTES + HYDRO_TAGBYTES];
    const record  *r;
    size_t         i;

    for (i = 0; i < count; i++) {
        r = &records[i];
        CHECK_AT(encrypt_record(tx, order, c, r) == 0, i);
        CHECK_AT(is_record(r, c, r->mlen + HYDRO_TAGBYTES), i);
        CHECK_AT(decrypt_record(rx, order, m, c, r) == 0, i);
        CHECK_AT(memcmp(m, pattern_bytes, r->mlen) == 0, i);
    }
}

static void
replay_session_ordered(void)
{
#define ORDERED_RECORD(I, OUTPUT)                                          \
    { 0, VEC_SESSION_ORDERED_M##I##_LEN, VEC_SESSION_ORDERED_AD##I##_LEN,  \
      OUTPUT(session_ordered, I) }
    static const record records[] = {
        ORDERED_RECORD(0, LISTED),  ORDERED_RECORD(1, LISTED),  ORDERED_RECORD(2, LISTED),
        ORDERED_RECORD(3, LISTED),  ORDERED_RECORD(4, LISTED),  ORDERED_RECORD(5, LISTED),
        ORDERED_RECORD(6, LISTED),  ORDERED_RECORD(7, HASHED),  ORDERED_RECORD(8, HASHED),
        ORDERED_RECORD(9, HASHED),  ORDERED_RECORD(10, HASHED), ORDERED_RECORD(11, LISTED),
        ORDERED_RECORD(12, LISTED), ORDERED_RECORD(13, LISTED),
    };
    hydro_session tx;
    hydro_session rx;

    CHECK(hydro_session_init_key(&tx, "ordered_", vec_session_ordered_key) == 0);
    CHECK(hydro_session_init_key(&rx, "ordered_", vec_session_ordered_key) == 0);
    check_records(&tx, &rx, ORDERED, records, COUNT(records));
    CHECK(squeezes(&tx, VECTOR(session_ordered, exporter)));
    CHECK(squeezes(&rx, VECTOR(session_ordered, exporter)));
}

static void
replay_session_final(void)
{
#define FINAL_RECORD(I) \
    { 0, VEC_SESSION_FINAL_M##I##_LEN, VEC_SESSION_FINAL_AD##I##_LEN, LISTED(session_final, I) }
    static const record records[] = {
        FINAL_RECORD(0), FINAL_RECORD(1), FINAL_RECORD(2), FINAL_RECORD(3), FINAL_RECORD(4),
    };
    hydro_session session;
    hydro_session tx;
    hydro_session rx;
    size_t        i;

    CHECK(hydro_session_init_key(&session, "final___", vec_session_final_key) == 0);
    for (i = 0; i < COUNT(records); i++) {
        tx = session;
        rx = session;
        check_records(&tx, &rx, FINAL, &records[i], 1);
        if (i == 0) {
            CHECK(encrypts_to(&session, 7, VECTOR(session_final, first)));
        }
    }
}

static void
replay_session_indexed(void)
{
#define INDEXED_RECORD(I, OUTPUT)                                         \
    { VEC_SESSION_INDEXED_MSG##I##_ID, VEC_SESSION_INDEXED_M##I##_LEN,    \
      VEC_SESSION_INDEXED_AD##I##_LEN, OUTPUT(session_indexed, I) }
    static const record records[] = {
        INDEXED_RECORD(0, LISTED), INDEXED_RECORD(1, LISTED), INDEXED_RECORD(2, LISTED),
        INDEXED_RECORD(3, HASHED), INDEXED_RECORD(4, LISTED), INDEXED_RECORD(5, LISTED),
    };
    static const record after = { 1, 5, 3, vec_session_indexed_after, NULL, NULL };
    hydro_session       st;

    CHECK(hydro_session_init_key(&st, "indexed_", vec_session_indexed_key) == 0);
    check_records(&st, &st, INDEXED, records, COUNT(records));
    CHECK(encrypts_to(&st, 0, VECTOR(session_indexed, ordered)));
    check_records(&st, &st, INDEXED, &after, 1);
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
replay_session_split(void)
{
    hydro_session      st;
    hydro_session_pair ini;
    hydro_session_pair res;

    CHECK(hydro_session_init_key(&st, "split___", vec_session_split_key) == 0);
    CHECK(hydro_session_split(&st, &ini, HYDRO_ROLE_INITIATOR) == 0);
    CHECK(hydro_session_init_key(&st, "split___", vec_session_split_key) == 0);
    CHECK(hydro_session_split(&st, &res, HYDRO_ROLE_RESPONDER) == 0);
    CHECK(memcmp(ini.binding, VECTOR(session_split, binding)) == 0);
    CHECK(memcmp(res.binding, VECTOR(session_split, binding)) == 0);

    CHECK(squeezes(&ini.tx, VECTOR(session_split, tx_out)));
    CHECK(squeezes(&res.rx, VECTOR(session_split, tx_out)));
    CHECK(squeezes(&ini.rx, VECTOR(session_split, rx_out)));
    CHECK(squeezes(&res.tx, VECTOR(session_split, rx_out)));

    CHECK(encrypts_to(&ini.tx, 3, VECTOR(session_split, i2r_0)));
    CHECK(encrypts_to(&res.tx, 4, VECTOR(session_split, r2i_0)));
    CHECK(encrypts_to(&ini.tx, 0, VECTOR(session_split, i2r_1)));
    CHECK(encrypts_to(&res.tx, 0, VECTOR(session_split, r2i_1)));
}

static void
replay_session_split_pending(void)
{
    hydro_session         st;
    hydro_session_pending pending;
    hydro_session_pair    res = { 0 };
    hydro_replay_window   win;
    uint64_t              bitmap[2];
    uint8_t               c[12 + HYDRO_TAGBYTES];
    uint8_t               m[11]      = { 0 };
    size_t                peer_index = 0;

    CHECK(hydro_session_init_key(&st, "split___", vec_session_split_pending_key) == 0);
    CHECK(hydro_session_split_pending(&st, &pending, HYDRO_ROLE_RESPONDER) == 0);
    if (current->variant == ORDERED) {
        CHECK(hydro_session_admit(&pending, &res, &peer_index, m, sizeof m,
                                  VECTOR(session_split_pending, i2r_0), adpat(3), 3) == 0);
        CHECK(peer_index == SIZE_MAX);
        CHECK(encrypts_to(&res.tx, 4, VECTOR(session_split_pending, r2i_0)));
        CHECK(decrypts(&res.rx, 0, VECTOR(session_split_pending, i2r_1)));
    } else {
        CHECK(hydro_replay_init(&win, bitmap, COUNT(bitmap)) == 0);
        CHECK(hydro_session_admit_at(&pending, &res, NULL, &win, m, sizeof m,
                                     VECTOR(session_split_pending, i2r_at), 5, adpat(3), 3) == 0);
        CHECK(hydro_session_encrypt_at(&res.tx, c, sizeof c, pattern(12), 12, 0, adpat(4), 4) == 0);
        CHECK(memcmp(c, VECTOR(session_split_pending, r2i_at)) == 0);
    }
    CHECK(memcmp(m, pattern_bytes, sizeof m) == 0);
    CHECK(memcmp(res.binding, VECTOR(session_split_pending, binding)) == 0);
}

static void
replay_secretbox(void)
{
#define BOX(I, OUTPUT) \
    { VEC_SECRETBOX_MSG##I##_ID, VEC_SECRETBOX_M##I##_LEN, 0, OUTPUT(secretbox, I) }
    static const record records[] = {
        BOX(0, LISTED), BOX(1, LISTED), BOX(2, LISTED),
        BOX(3, LISTED), BOX(4, LISTED), BOX(5, HASHED),
    };
    static uint8_t c[MAX_INPUTBYTES + HYDRO_SECRETBOX_HEADERBYTES];
    static uint8_t m[MAX_INPUTBYTES + HYDRO_SECRETBOX_HEADERBYTES];
    uint8_t        keys[2 * HYDRO_KEYBYTES];
    const record  *r;
    const uint8_t *in;
    size_t         clen;
    size_t         i;

    seed_drbg(vec_secretbox_drbg_seed);
    for (i = 0; i < COUNT(records); i++) {
        r    = &records[i];
        clen = r->mlen + HYDRO_SECRETBOX_HEADERBYTES;
        in   = place_message(c, r->mlen);
        CHECK_AT(hydro_secretbox_encrypt(c, sizeof c, in, r->mlen, r->msg_id, "secretbx",
                                         vec_secretbox_key) == 0,
                 i);
        CHECK_AT(is_record(r, c, clen), i);
        in = place_ciphertext(m, r->mlen, c, clen);
        CHECK_AT(hydro_secretbox_decrypt(m, sizeof m, in, clen, r->msg_id, "secretbx",
                                         vec_secretbox_key) ==
                     0,
                 i);
        CHECK_AT(memcmp(m, pattern_bytes, r->mlen) == 0, i);
    }

    memcpy(keys, vec_secretbox_other_key, HYDRO_KEYBYTES);
    memcpy(&keys[HYDRO_KEYBYTES], vec_secretbox_key, HYDRO_KEYBYTES);
    in = place_ciphertext(m, VEC_SECRETBOX_M1_LEN, VECTOR(secretbox, c1));
    CHECK(hydro_secretbox_decrypt_keyring(m, sizeof m, in, sizeof vec_secretbox_c1,
                                          VEC_SECRETBOX_MSG1_ID, "secretbx", keys, 2) == 0);
    CHECK(memcmp(m, pattern_bytes, VEC_SECRETBOX_M1_LEN) == 0);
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

static void
replay_kdf(void)
{
#define KDF_VECTOR(I)                                                                      \
    { VEC_KDF_SUBKEY##I##_ID, vec_kdf_subkey##I, vec_kdf_anon_subkey##I, vec_kdf_bytes##I, \
      vec_kdf_anon_bytes##I }
    static const struct {
        uint64_t       subkey_id;
        const uint8_t *subkey;
        const uint8_t *anon_subkey;
        const uint8_t *bytes;
        const uint8_t *anon_bytes;
    } vectors[] = {
        KDF_VECTOR(0),
        KDF_VECTOR(1),
        KDF_VECTOR(2),
    };
    uint8_t  subkey[HYDRO_KEYBYTES];
    uint8_t  bytes[200];
    uint64_t id;
    size_t   i;

    for (i = 0; i < COUNT(vectors); i++) {
        id = vectors[i].subkey_id;
        CHECK_AT(hydro_kdf_derive(subkey, id, "kdf_test", vec_kdf_master_key) == 0, i);
        CHECK_AT(memcmp(subkey, vectors[i].subkey, sizeof subkey) == 0, i);
        CHECK_AT(hydro_kdf_derive(subkey, id, "kdf_test", vec_kdf_anon_master_key) == 0, i);
        CHECK_AT(memcmp(subkey, vectors[i].anon_subkey, sizeof subkey) == 0, i);
        CHECK_AT(hydro_kdf_derive_bytes(bytes, 200, id, "kdf_test", vec_kdf_master_key) == 0, i);
        CHECK_AT(memcmp(bytes, vectors[i].bytes, 200) == 0, i);
        CHECK_AT(hydro_kdf_derive_bytes(bytes, 16, id, "kdf_test", vec_kdf_anon_master_key) == 0,
                 i);
        CHECK_AT(memcmp(bytes, vectors[i].anon_bytes, 16) == 0, i);
    }
}

static void
replay_pwhash_deterministic(void)
{
#define PWHASH_VECTOR(I)                                                           \
    { VEC_PWHASH_DETERMINISTIC_RUN##I##_OPSLIMIT, vec_pwhash_deterministic_key##I, \
      vec_pwhash_deterministic_mk_key##I, vec_pwhash_deterministic_mk_bytes##I }
    static const struct {
        uint64_t       opslimit;
        const uint8_t *key;
        const uint8_t *mk_key;
        const uint8_t *mk_bytes;
    } vectors[] = {
        PWHASH_VECTOR(0),
        PWHASH_VECTOR(1),
        PWHASH_VECTOR(2),
    };
    const char    *passwd     = (const char *) vec_pwhash_deterministic_passwd;
    const size_t   passwd_len = sizeof vec_pwhash_deterministic_passwd;
    const uint8_t *salt       = vec_pwhash_deterministic_salt;
    const uint8_t *master_key = vec_pwhash_deterministic_master_key;
    uint8_t        key[HYDRO_KEYBYTES];
    uint8_t        bytes[150];
    uint64_t       opslimit;
    size_t         i;

    for (i = 0; i < COUNT(vectors); i++) {
        opslimit = vectors[i].opslimit;
        CHECK_AT(hydro_pwhash_deterministic(key, passwd, passwd_len, "pwh_test", NULL, salt,
                                            opslimit) == 0,
                 i);
        CHECK_AT(memcmp(key, vectors[i].key, sizeof key) == 0, i);
        CHECK_AT(hydro_pwhash_deterministic(key, passwd, passwd_len, "pwh_test", master_key, salt,
                                            opslimit) == 0,
                 i);
        CHECK_AT(memcmp(key, vectors[i].mk_key, sizeof key) == 0, i);
        CHECK_AT(hydro_pwhash_deterministic_bytes(bytes, sizeof bytes, passwd, passwd_len,
                                                  "pwh_test", master_key, salt, opslimit) == 0,
                 i);
        CHECK_AT(memcmp(bytes, vectors[i].mk_bytes, sizeof bytes) == 0, i);
    }
    CHECK(hydro_pwhash_deterministic(key, NULL, 0, "pwh_test", NULL, salt, 1) == 0);
    CHECK(memcmp(key, VECTOR(pwhash_deterministic, empty_key)) == 0);
}

static void
replay_pwhash_create(void)
{
    const char    *passwd     = (const char *) vec_pwhash_create_passwd;
    const size_t   passwd_len = sizeof vec_pwhash_create_passwd;
    const uint8_t *master_key = vec_pwhash_create_master_key;
    uint8_t        stored[HYDRO_PWHASH_STOREDBYTES];
    uint8_t        stored2[HYDRO_PWHASH_STOREDBYTES];
    uint8_t        key[HYDRO_KEYBYTES];

    seed_drbg(vec_pwhash_create_drbg_seed);
    CHECK(hydro_pwhash_create(stored, key, passwd, passwd_len, "userfile", master_key, 10) == 0);
    CHECK(memcmp(stored, VECTOR(pwhash_create, stored)) == 0);
    CHECK(memcmp(key, VECTOR(pwhash_create, static_key)) == 0);
    CHECK(hydro_pwhash_create(stored2, NULL, passwd, passwd_len, NULL, master_key, 1) == 0);
    CHECK(memcmp(stored2, VECTOR(pwhash_create, stored2)) == 0);

    CHECK(hydro_pwhash_verify(stored, sizeof stored, passwd, passwd_len, master_key, 10) == 0);
    CHECK(hydro_pwhash_verify(stored, sizeof stored, passwd, passwd_len - 1, master_key, 10) == -1);
    CHECK(hydro_pwhash_derive_static_key(key, stored, sizeof stored, passwd, passwd_len, "otherctx",
                                         master_key, 10) == 0);
    CHECK(memcmp(key, VECTOR(pwhash_create, other_static_key)) == 0);
}

static void
replay_pwhash_upgrade_reencrypt(void)
{
    const char       *passwd         = (const char *) vec_pwhash_upgrade_reencrypt_passwd;
    const size_t      passwd_len     = sizeof vec_pwhash_upgrade_reencrypt_passwd;
    const uint8_t    *master_key     = vec_pwhash_upgrade_reencrypt_master_key;
    const uint8_t    *new_master_key = vec_pwhash_upgrade_reencrypt_new_master_key;
    hydro_pwhash_info info           = { 0 };
    uint8_t           stored[HYDRO_PWHASH_STOREDBYTES];
    uint8_t           static_key[HYDRO_KEYBYTES];
    uint8_t           master_keys[2 * HYDRO_KEYBYTES];
    uint8_t           next_draw[16];

    seed_drbg(vec_pwhash_upgrade_reencrypt_drbg_seed);
    CHECK(hydro_pwhash_create(stored, static_key, passwd, passwd_len, "userfile", master_key, 5) ==
          0);
    CHECK(memcmp(stored, VECTOR(pwhash_upgrade_reencrypt, created)) == 0);
    CHECK(memcmp(static_key, VECTOR(pwhash_upgrade_reencrypt, static_key)) == 0);
    CHECK(hydro_pwhash_upgrade(stored, sizeof stored, master_key, 12) == 0);
    CHECK(memcmp(stored, VECTOR(pwhash_upgrade_reencrypt, upgraded)) == 0);
    CHECK(hydro_pwhash_upgrade(stored, sizeof stored, master_key, 12) == 0);
    CHECK(memcmp(stored, VECTOR(pwhash_upgrade_reencrypt, upgraded_same)) == 0);
    CHECK(hydro_pwhash_reencrypt(stored, sizeof stored, master_key, new_master_key) == 0);
    CHECK(memcmp(stored, VECTOR(pwhash_upgrade_reencrypt, reencrypted)) == 0);
    memset(static_key, 0, sizeof static_key);
    CHECK(hydro_pwhash_derive_static_key(static_key, stored, sizeof stored, passwd, passwd_len,
                                         "userfile", new_master_key, 12) == 0);
    CHECK(memcmp(static_key, VECTOR(pwhash_upgrade_reencrypt, static_key)) == 0);

    memcpy(master_keys, master_key, HYDRO_KEYBYTES);
    memcpy(&master_keys[HYDRO_KEYBYTES], new_master_key, HYDRO_KEYBYTES);
    CHECK(hydro_pwhash_inspect(&info, stored, sizeof stored, master_keys, 2, 8) == 0);
    CHECK(info.opslimit_base == VEC_PWHASH_UPGRADE_REENCRYPT_BASE_OPSLIMIT);
    CHECK(info.opslimit_curr == VEC_PWHASH_UPGRADE_REENCRYPT_CURR_OPSLIMIT);
    CHECK(info.effective_opslimit == VEC_PWHASH_UPGRADE_REENCRYPT_EFFECTIVE_OPSLIMIT);
    CHECK(info.master_key_index == VEC_PWHASH_UPGRADE_REENCRYPT_MASTER_KEY_INDEX);
    CHECK(info.needs_rebase == VEC_PWHASH_UPGRADE_REENCRYPT_NEEDS_REBASE_FLAG);
    hydro_random_buf(next_draw, sizeof next_draw);
    CHECK(memcmp(next_draw, VECTOR(pwhash_upgrade_reencrypt, next_draw)) == 0);
}

static void
replay_random_sequence(void)
{
    static const uint64_t dice[] = {
        VEC_RANDOM_SEQUENCE_DICE0_U32,
        VEC_RANDOM_SEQUENCE_DICE1_U32,
        VEC_RANDOM_SEQUENCE_DICE2_U32,
        VEC_RANDOM_SEQUENCE_DICE3_U32,
    };
    static const uint64_t big[] = {
        VEC_RANDOM_SEQUENCE_BIG0_U32, VEC_RANDOM_SEQUENCE_BIG1_U32, VEC_RANDOM_SEQUENCE_BIG2_U32,
        VEC_RANDOM_SEQUENCE_BIG3_U32, VEC_RANDOM_SEQUENCE_BIG4_U32, VEC_RANDOM_SEQUENCE_BIG5_U32,
        VEC_RANDOM_SEQUENCE_BIG6_U32, VEC_RANDOM_SEQUENCE_BIG7_U32,
    };
    uint8_t buf[9000];
    size_t  i;

    seed_drbg(vec_random_sequence_drbg_seed);
    hydro_random_buf(buf, 16);
    CHECK(memcmp(buf, VECTOR(random_sequence, buf0)) == 0);
    CHECK(hydro_random_u32() == VEC_RANDOM_SEQUENCE_FIRST_U32);
    CHECK(hydro_random_uniform(1) == 0);
    hydro_random_buf(NULL, 0);
    for (i = 0; i < COUNT(dice); i++) {
        CHECK_AT(hydro_random_uniform(6) == dice[i], i);
    }
    for (i = 0; i < COUNT(big); i++) {
        CHECK_AT(hydro_random_uniform((uint32_t) VEC_RANDOM_SEQUENCE_BIG_BOUND) == big[i], i);
    }
    hydro_random_buf(buf, 300);
    CHECK(memcmp(buf, VECTOR(random_sequence, buf1)) == 0);
    hydro_random_ratchet();
    hydro_random_buf(buf, 32);
    CHECK(memcmp(buf, VECTOR(random_sequence, buf2)) == 0);
    hydro_random_inject_entropy(pattern(5), 5);
    hydro_random_buf(buf, 32);
    CHECK(memcmp(buf, VECTOR(random_sequence, buf3)) == 0);
    hydro_random_inject_entropy(NULL, 0);
    hydro_random_inject_entropy(pattern(40), 40);
    hydro_random_buf(buf, 32);
    CHECK(memcmp(buf, VECTOR(random_sequence, buf4)) == 0);
    hydro_random_buf(buf, 9000);
    CHECK(has_digest(buf, 9000, vec_random_sequence_buf5_digest));
    CHECK(hydro_random_u32() == VEC_RANDOM_SEQUENCE_LAST_U32);
}

static void
replay_random_long_first_seed(void)
{
    uint8_t out[32];

    hydro_random_inject_entropy(VECTOR(random_long_first_seed, entropy));
    hydro_random_buf(out, sizeof out);
    CHECK(memcmp(out, VECTOR(random_long_first_seed, out)) == 0);
}

static void
replay_random_deterministic(void)
{
    static const size_t lens[]    = { 0, 1, 32, 128, 129, 300 };
    uint8_t             out[9000] = { 0 };
    size_t              i;

    for (i = 0; i < COUNT(lens); i++) {
        hydro_random_buf_deterministic(out, lens[i], vec_random_deterministic_seed);
        CHECK_AT(memcmp(out, vec_random_deterministic_out, lens[i]) == 0, lens[i]);
    }
    hydro_random_buf_deterministic(out, 9000, vec_random_deterministic_seed);
    CHECK(has_digest(out, 9000, vec_random_deterministic_long_out_digest));
}

static void
replay_kx_keygen(void)
{
    hydro_kx_keypair kp;
    hydro_kx_keypair kp2;

    hydro_kx_keygen_deterministic(&kp, vec_kx_keygen_seed);
    CHECK(memcmp(kp.pk, VECTOR(kx_keygen, pk)) == 0);
    CHECK(memcmp(kp.sk.bytes, VECTOR(kx_keygen, sk)) == 0);
    CHECK(hydro_kx_sk_to_keypair(&kp2, &kp.sk) == 0);
    CHECK(memcmp(kp2.pk, VECTOR(kx_keygen, pk)) == 0);
    CHECK(memcmp(kp2.sk.bytes, VECTOR(kx_keygen, sk)) == 0);
    CHECK(hydro_kx_pk_validate(VECTOR(kx_keygen, pk)) == 0);
}

static void
replay_kem(void)
{
    hydro_kx_keypair kp;
    hydro_session    a = { 0 };
    hydro_session    b = { 0 };
    uint8_t          packet[HYDRO_KEM_PACKETBYTES];

    seed_drbg(vec_kem_drbg_seed);
    hydro_kx_keygen_deterministic(&kp, vec_kem_kp_seed);
    CHECK(hydro_kem_encaps(&a, packet, "kem_test", kp.pk) == 0);
    CHECK(memcmp(packet, VECTOR(kem, packet)) == 0);
    CHECK(hydro_kem_decaps(&b, packet, sizeof packet, "kem_test", &kp) == 0);
    CHECK(squeezes(&a, VECTOR(kem, out)));
    CHECK(squeezes(&b, VECTOR(kem, out)));
    CHECK(encrypts_to(&a, 7, VECTOR(kem, c)));

    packet[HYDRO_HEADERBYTES] ^= 1;
    CHECK(hydro_kem_decaps(&b, packet, sizeof packet, "kem_test", &kp) == 0);
    CHECK(squeezes(&b, VECTOR(kem, reject_out)));
}

/* The members that a scenario doesn't have are NULL. */
typedef struct kx_vectors {
    const uint8_t *drbg_seed;
    const uint8_t *i_seed;
    const uint8_t *r_seed;
    const uint8_t *p0_seed;
    const uint8_t *p2_seed;
    const uint8_t *psk;
    const uint8_t *packet1;
    const uint8_t *packet2;
    const uint8_t *packet3;
    const uint8_t *packet4;
    const uint8_t *i2r;
    const uint8_t *r2i;
    const uint8_t *binding;
} kx_vectors;

#define KX_START(SCENARIO)                                                      \
    .drbg_seed = vec_##SCENARIO##_drbg_seed, .r_seed = vec_##SCENARIO##_r_seed, \
    .packet1 = vec_##SCENARIO##_packet1
#define KX_TRAFFIC(SCENARIO)                                      \
    .i2r = vec_##SCENARIO##_i2r, .r2i = vec_##SCENARIO##_r2i,     \
    .binding = vec_##SCENARIO##_binding

static void
check_kx_traffic(const kx_vectors *v, hydro_session_pair *ini, hydro_session_pair *res,
                 hydro_session_pending *pending, size_t peer_index)
{
    const size_t i2r_len = 13 + HYDRO_TAGBYTES;
    const size_t r2i_len = 14 + HYDRO_TAGBYTES;
    uint8_t      m[13]   = { 0 };
    size_t       index   = 0;

    CHECK(encrypts_to(&ini->tx, 3, v->i2r, i2r_len));
    CHECK(hydro_session_admit(pending, res, &index, m, sizeof m, v->i2r, i2r_len, adpat(3), 3) ==
          0);
    CHECK(memcmp(m, pattern_bytes, sizeof m) == 0);
    CHECK(index == peer_index);
    CHECK(encrypts_to(&res->tx, 0, v->r2i, r2i_len));
    CHECK(memcmp(ini->binding, v->binding, sizeof ini->binding) == 0);
    CHECK(memcmp(res->binding, v->binding, sizeof res->binding) == 0);
}

static void
replay_kx_n(void)
{
    static const kx_vectors vectors[] = {
        { KX_START(kx_n), .i2r = vec_kx_n_i2r },
        { KX_START(kx_n_psk), .i2r = vec_kx_n_psk_i2r, .psk = vec_kx_n_psk_psk },
    };
    const kx_vectors *v  = &vectors[current->variant];
    hydro_session     tx = { 0 };
    hydro_session     rx = { 0 };
    hydro_kx_keypair  r;
    uint8_t           packet1[HYDRO_KX_N_PACKET1BYTES];

    seed_drbg(v->drbg_seed);
    hydro_kx_keygen_deterministic(&r, v->r_seed);
    CHECK(hydro_kx_n_1(&tx, packet1, "kx_n_ctx", v->psk, r.pk) == 0);
    CHECK(memcmp(packet1, v->packet1, sizeof packet1) == 0);
    CHECK(hydro_kx_n_2(&rx, packet1, sizeof packet1, "kx_n_ctx", v->psk, &r) == 0);
    CHECK(encrypts_to(&tx, 3, v->i2r, sizeof vec_kx_n_i2r));
    CHECK(decrypts(&rx, 3, v->i2r, sizeof vec_kx_n_i2r));
}

static void
replay_kx_nk(void)
{
    static const kx_vectors vectors[] = {
        { KX_START(kx_nk), KX_TRAFFIC(kx_nk), .packet2 = vec_kx_nk_packet2 },
        { KX_START(kx_nk_psk), KX_TRAFFIC(kx_nk_psk), .packet2 = vec_kx_nk_psk_packet2,
          .psk = vec_kx_nk_psk_psk },
    };
    const kx_vectors     *v   = &vectors[current->variant];
    hydro_session_pair    ini = { 0 };
    hydro_session_pair    res = { 0 };
    hydro_session_pending pending;
    hydro_kx_state        st;
    hydro_kx_keypair      r;
    uint8_t               packet1[HYDRO_KX_NK_PACKET1BYTES];
    uint8_t               packet2[HYDRO_KX_NK_PACKET2BYTES];

    seed_drbg(v->drbg_seed);
    hydro_kx_keygen_deterministic(&r, v->r_seed);
    CHECK(hydro_kx_nk_1(&st, packet1, "kx_nkctx", v->psk, r.pk) == 0);
    CHECK(memcmp(packet1, v->packet1, sizeof packet1) == 0);
    CHECK(hydro_kx_nk_2(&pending, packet2, packet1, sizeof packet1, "kx_nkctx", v->psk, &r) == 0);
    CHECK(memcmp(packet2, v->packet2, sizeof packet2) == 0);
    CHECK(hydro_kx_nk_3(&st, &ini, packet2, sizeof packet2) == 0);
    check_kx_traffic(v, &ini, &res, &pending, SIZE_MAX);
}

static void
replay_kx_nn(void)
{
    static const kx_vectors v = { .drbg_seed = vec_kx_nn_drbg_seed, .psk = vec_kx_nn_psk,
                                  .packet1 = vec_kx_nn_packet1, .packet2 = vec_kx_nn_packet2,
                                  KX_TRAFFIC(kx_nn) };
    hydro_session_pair    ini = { 0 };
    hydro_session_pair    res = { 0 };
    hydro_session_pending pending;
    hydro_kx_state        st;
    uint8_t               packet1[HYDRO_KX_NN_PACKET1BYTES];
    uint8_t               packet2[HYDRO_KX_NN_PACKET2BYTES];

    seed_drbg(v.drbg_seed);
    CHECK(hydro_kx_nn_1(&st, packet1, "kx_nnctx", v.psk) == 0);
    CHECK(memcmp(packet1, v.packet1, sizeof packet1) == 0);
    CHECK(hydro_kx_nn_2(&pending, packet2, packet1, sizeof packet1, "kx_nnctx", v.psk) == 0);
    CHECK(memcmp(packet2, v.packet2, sizeof packet2) == 0);
    CHECK(hydro_kx_nn_3(&st, &ini, packet2, sizeof packet2) == 0);
    check_kx_traffic(&v, &ini, &res, &pending, SIZE_MAX);
}

static void
replay_kx_kk(void)
{
#define KX_KK(SCENARIO) \
    KX_START(SCENARIO), .i_seed = vec_##SCENARIO##_i_seed, .packet2 = vec_##SCENARIO##_packet2
#define KX_PEERS(SCENARIO) \
    .p0_seed = vec_##SCENARIO##_p0_seed, .p2_seed = vec_##SCENARIO##_p2_seed
    static const kx_vectors vectors[] = {
        { KX_KK(kx_kk), KX_TRAFFIC(kx_kk) },
        { KX_KK(kx_kk_keyring_match), KX_PEERS(kx_kk_keyring_match),
          KX_TRAFFIC(kx_kk_keyring_match) },
        { KX_KK(kx_kk_keyring_miss), KX_PEERS(kx_kk_keyring_miss) },
    };
    const int             variant = current->variant;
    const kx_vectors     *v       = &vectors[variant];
    hydro_session_pair    ini     = { 0 };
    hydro_session_pair    res     = { 0 };
    hydro_session_pending pending;
    hydro_kx_state        st;
    hydro_kx_keypair      i;
    hydro_kx_keypair      r;
    hydro_kx_keypair      p0;
    hydro_kx_keypair      p2;
    uint8_t               peers[3][HYDRO_KX_PUBLICKEYBYTES];
    uint8_t               packet1[HYDRO_KX_KK_PACKET1BYTES];
    uint8_t               packet2[HYDRO_KX_KK_PACKET2BYTES];
    uint8_t               next_draw[16];

    seed_drbg(v->drbg_seed);
    hydro_kx_keygen_deterministic(&i, v->i_seed);
    hydro_kx_keygen_deterministic(&r, v->r_seed);
    CHECK(hydro_kx_kk_1(&st, packet1, "kx_kkctx", r.pk, &i) == 0);
    CHECK(memcmp(packet1, v->packet1, sizeof packet1) == 0);
    if (variant == ONE_PEER) {
        CHECK(hydro_kx_kk_2(&pending, packet2, packet1, sizeof packet1, "kx_kkctx", i.pk, &r) == 0);
    } else {
        hydro_kx_keygen_deterministic(&p0, v->p0_seed);
        hydro_kx_keygen_deterministic(&p2, v->p2_seed);
        memcpy(peers[0], p0.pk, sizeof p0.pk);
        memcpy(peers[1], variant == KEYRING_MATCH ? i.pk : p2.pk, sizeof i.pk);
        memcpy(peers[2], p2.pk, sizeof p2.pk);
        CHECK(hydro_kx_kk_2_keyring(&pending, packet2, packet1, sizeof packet1, "kx_kkctx",
                                    peers[0], variant == KEYRING_MATCH ? 3 : 2, &r, 1) == 0);
    }
    CHECK(memcmp(packet2, v->packet2, sizeof packet2) == 0);
    if (variant == KEYRING_MISS) {
        CHECK(hydro_kx_kk_3(&st, &ini, packet2, sizeof packet2, &i) == -1);
        hydro_random_buf(next_draw, sizeof next_draw);
        CHECK(memcmp(next_draw, VECTOR(kx_kk_keyring_miss, next_draw)) == 0);
        return;
    }
    CHECK(hydro_kx_kk_3(&st, &ini, packet2, sizeof packet2, &i) == 0);
    check_kx_traffic(v, &ini, &res, &pending, variant == KEYRING_MATCH ? 1 : 0);
}

static void
replay_kx_xx(void)
{
#define KX_XX(SCENARIO)                                                                       \
    KX_START(SCENARIO), KX_TRAFFIC(SCENARIO), .i_seed = vec_##SCENARIO##_i_seed,              \
        .packet2 = vec_##SCENARIO##_packet2, .packet3 = vec_##SCENARIO##_packet3,             \
        .packet4 = vec_##SCENARIO##_packet4
    static const kx_vectors vectors[] = {
        { KX_XX(kx_xx) },
        { KX_XX(kx_xx_psk), .psk = vec_kx_xx_psk_psk },
    };
    const kx_vectors     *v   = &vectors[current->variant];
    hydro_session_pair    ini = { 0 };
    hydro_session_pair    res = { 0 };
    hydro_session_pending pending;
    hydro_kx_state        si;
    hydro_kx_state        sr;
    hydro_kx_keypair      i;
    hydro_kx_keypair      r;
    uint8_t               packet1[HYDRO_KX_XX_PACKET1BYTES];
    uint8_t               packet2[HYDRO_KX_XX_PACKET2BYTES];
    uint8_t               packet3[HYDRO_KX_XX_PACKET3BYTES];
    uint8_t               packet4[HYDRO_KX_XX_PACKET4BYTES];
    uint8_t               peer_pk[HYDRO_KX_PUBLICKEYBYTES];

    seed_drbg(v->drbg_seed);
    hydro_kx_keygen_deterministic(&i, v->i_seed);
    hydro_kx_keygen_deterministic(&r, v->r_seed);
    CHECK(hydro_kx_xx_1(&si, packet1, "kx_xxctx", v->psk) == 0);
    CHECK(memcmp(packet1, v->packet1, sizeof packet1) == 0);
    CHECK(hydro_kx_xx_2(&sr, packet2, packet1, sizeof packet1, "kx_xxctx", v->psk, &r) == 0);
    CHECK(memcmp(packet2, v->packet2, sizeof packet2) == 0);
    CHECK(hydro_kx_xx_3a(&si, peer_pk, packet2, sizeof packet2) == 0);
    CHECK(memcmp(peer_pk, r.pk, sizeof peer_pk) == 0);
    CHECK(hydro_kx_xx_3b(&si, packet3, peer_pk, &i) == 0);
    CHECK(memcmp(packet3, v->packet3, sizeof packet3) == 0);
    CHECK(hydro_kx_xx_4(&sr, &pending, packet4, peer_pk, packet3, sizeof packet3, &r) == 0);
    CHECK(memcmp(packet4, v->packet4, sizeof packet4) == 0);
    CHECK(memcmp(peer_pk, i.pk, sizeof peer_pk) == 0);
    CHECK(hydro_kx_xx_5(&si, &ini, packet4, sizeof packet4, &i) == 0);
    check_kx_traffic(v, &ini, &res, &pending, SIZE_MAX);
}

static void
replay_sign_keygen(void)
{
    static hydro_sign_keypair kp;
    static hydro_sign_keypair kp2;

    hydro_sign_keygen_deterministic(&kp, vec_sign_keygen_seed);
    CHECK(memcmp(kp.sk.bytes, VECTOR(sign_keygen, sk)) == 0);
    CHECK(memcmp(kp.pk, VECTOR(sign_keygen, pk_start)) == 0);
    CHECK(has_digest(kp.pk, sizeof kp.pk, vec_sign_keygen_pk_digest));
    CHECK(hydro_sign_sk_to_keypair(&kp2, &kp.sk) == 0);
    CHECK(memcmp(&kp2, &kp, sizeof kp2) == 0);
}

static int
sign(uint8_t csig[HYDRO_SIGN_BYTES], size_t len, const hydro_sign_keypair *kp)
{
    static hydro_sign_sk_expanded exp_sk;
    hydro_sign_state              state;

    if (current->variant == EXPANDED) {
        CHECK(hydro_sign_expand_sk(&exp_sk, &kp->sk) == 0);
        return hydro_sign_create_expanded(csig, pattern(len), len, "signtest", &exp_sk);
    }
    if (current->variant == STREAMING) {
        CHECK(hydro_sign_init(&state, "signtest") == 0);
        CHECK(hydro_sign_update(&state, pattern(len), len) == 0);
        return hydro_sign_final_create(&state, csig, &kp->sk);
    }
    return hydro_sign_create(csig, pattern(len), len, "signtest", &kp->sk);
}

static int
verify(const uint8_t csig[HYDRO_SIGN_BYTES], size_t len, const hydro_sign_keypair *kp)
{
    static hydro_sign_pk_expanded exp_pk;
    hydro_sign_state              state;

    if (current->variant == EXPANDED) {
        CHECK(hydro_sign_expand_pk(&exp_pk, kp->pk) == 0);
        return hydro_sign_verify_expanded(csig, HYDRO_SIGN_BYTES, pattern(len), len, "signtest",
                                          &exp_pk);
    }
    if (current->variant == STREAMING) {
        CHECK(hydro_sign_init(&state, "signtest") == 0);
        CHECK(hydro_sign_update(&state, pattern(len), len) == 0);
        return hydro_sign_final_verify(&state, csig, HYDRO_SIGN_BYTES, kp->pk);
    }
    return hydro_sign_verify(csig, HYDRO_SIGN_BYTES, pattern(len), len, "signtest", kp->pk);
}

static void
replay_sign_create(void)
{
    static const struct {
        size_t         len;
        const uint8_t *csig;
    } vectors[] = {
        { 0, vec_sign_create_sig_0 },
        { 100, vec_sign_create_sig_100 },
        { 8193, vec_sign_create_sig_8193 },
        { 100, vec_sign_create_sig_key_7 },
    };
    static hydro_sign_keypair kp;
    uint8_t                   csig[HYDRO_SIGN_BYTES];
    size_t                    i;

    seed_drbg(vec_sign_create_drbg_seed);
    hydro_sign_keygen_deterministic(&kp, vec_sign_create_seed);
    for (i = 0; i < COUNT(vectors); i++) {
        if (vectors[i].csig == vec_sign_create_sig_key_7) {
            hydro_sign_set_key_id(&kp, 7);
        }
        CHECK_AT(sign(csig, vectors[i].len, &kp) == 0, i);
        CHECK_AT(memcmp(csig, vectors[i].csig, sizeof csig) == 0, i);
        CHECK_AT(verify(csig, vectors[i].len, &kp) == 0, i);
        CHECK_AT(verify(csig, vectors[i].len + 1, &kp) == -1, i);
    }
}

static void
replay_sign_retry(void)
{
    static hydro_sign_keypair kp;
    uint8_t                   csig[HYDRO_SIGN_BYTES];

    seed_drbg(vec_sign_retry_drbg_seed);
    hydro_sign_keygen_deterministic(&kp, vec_sign_retry_seed);
    CHECK(sign(csig, VEC_SIGN_RETRY_MSG_LEN, &kp) == 0);
    CHECK(memcmp(csig, VECTOR(sign_retry, sig)) == 0);
}

static void
replay_sign_expanded(void)
{
    static hydro_sign_keypair     kp;
    static hydro_sign_pk_expanded exp_pk;
    static hydro_sign_sk_expanded exp_sk;
    const uint8_t                *p1 = exp_pk.p123;
    const uint8_t                *p2 = &p1[148992];
    const uint8_t                *p3 = &p2[196608];
    const uint8_t                *s  = &exp_sk.o_p1_s[3072 + 148992];

    hydro_sign_keygen_deterministic(&kp, vec_sign_expanded_seed);
    CHECK(hydro_sign_expand_pk(&exp_pk, kp.pk) == 0);
    CHECK(memcmp(exp_pk.header, VECTOR(sign_expanded, header)) == 0);
    CHECK(memcmp(exp_pk.pk_digest, VECTOR(sign_expanded, uov_digest)) == 0);
    CHECK(has_digest(exp_pk.p123, sizeof exp_pk.p123, vec_sign_expanded_p123_digest));
    CHECK(has_digest(p1, 148992, vec_sign_expanded_p1_digest));
    CHECK(has_digest(p2, 196608, vec_sign_expanded_p2_digest));
    CHECK(has_digest(p3, 66560, vec_sign_expanded_p3_digest));

    CHECK(hydro_sign_expand_sk(&exp_sk, &kp.sk) == 0);
    CHECK(memcmp(exp_sk.header, VECTOR(sign_expanded, header)) == 0);
    CHECK(memcmp(exp_sk.pk_digest, VECTOR(sign_expanded, uov_digest)) == 0);
    CHECK(memcmp(exp_sk.sk_seed, VECTOR(sign_expanded, sk_seed)) == 0);
    CHECK(has_digest(exp_sk.o_p1_s, sizeof exp_sk.o_p1_s, vec_sign_expanded_o_p1_s_digest));
    CHECK(memcmp(exp_sk.o_p1_s, VECTOR(sign_expanded, o)) == 0);
    CHECK(has_digest(s, 196608, vec_sign_expanded_s_digest));
}

static const scenario scenarios[] = {
    { "keygen_deterministic", replay_keygen_deterministic, 0 },
    { "keygen_random", replay_keygen_random, 0 },
    { "session_deterministic", replay_session_deterministic, 0 },
    { "session_key_only", replay_session_key_only, 0 },
    { "session_auto_nonce", replay_session_auto_nonce, 0 },
    { "session_explicit_nonce", replay_session_explicit_nonce, 0 },
    { "session_ordered", replay_session_ordered, DISJOINT },
    { "session_ordered, in place", replay_session_ordered, IN_PLACE },
    { "session_ordered, detached", replay_session_ordered, DETACHED },
    { "session_final", replay_session_final, DISJOINT },
    { "session_final, in place", replay_session_final, IN_PLACE },
    { "session_indexed", replay_session_indexed, DISJOINT },
    { "session_indexed, in place", replay_session_indexed, IN_PLACE },
    { "session_indexed, detached", replay_session_indexed, DETACHED },
    { "session_absorb_squeeze", replay_session_absorb_squeeze, 0 },
    { "session_ratchet", replay_session_ratchet, 0 },
    { "session_split", replay_session_split, 0 },
    { "session_split_pending, ordered", replay_session_split_pending, ORDERED },
    { "session_split_pending, indexed", replay_session_split_pending, INDEXED },
    { "secretbox", replay_secretbox, DISJOINT },
    { "secretbox, in place", replay_secretbox, IN_PLACE },
    { "hash_unkeyed", replay_hash, WITHOUT_KEY },
    { "hash_keyed", replay_hash, WITH_KEY },
    { "kdf", replay_kdf, 0 },
    { "pwhash_deterministic", replay_pwhash_deterministic, 0 },
    { "pwhash_create", replay_pwhash_create, 0 },
    { "pwhash_upgrade_reencrypt", replay_pwhash_upgrade_reencrypt, 0 },
    { "random_sequence", replay_random_sequence, 0 },
    { "random_long_first_seed", replay_random_long_first_seed, 0 },
    { "random_deterministic", replay_random_deterministic, 0 },
    { "kx_keygen", replay_kx_keygen, 0 },
    { "kem", replay_kem, 0 },
    { "kx_n", replay_kx_n, WITHOUT_KEY },
    { "kx_n_psk", replay_kx_n, WITH_KEY },
    { "kx_nk", replay_kx_nk, WITHOUT_KEY },
    { "kx_nk_psk", replay_kx_nk, WITH_KEY },
    { "kx_kk", replay_kx_kk, ONE_PEER },
    { "kx_kk_keyring_match", replay_kx_kk, KEYRING_MATCH },
    { "kx_kk_keyring_miss", replay_kx_kk, KEYRING_MISS },
    { "kx_xx", replay_kx_xx, WITHOUT_KEY },
    { "kx_xx_psk", replay_kx_xx, WITH_KEY },
    { "kx_nn", replay_kx_nn, 0 },
    { "sign_keygen", replay_sign_keygen, 0 },
    { "sign_create", replay_sign_create, ONE_SHOT },
    { "sign_create, expanded keys", replay_sign_create, EXPANDED },
    { "sign_create, streaming", replay_sign_create, STREAMING },
    { "sign_retry", replay_sign_retry, ONE_SHOT },
    { "sign_expanded", replay_sign_expanded, 0 },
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
    const int max_ways = hydro_internal_test_max_ways;
    int       failures_before;
    int       ways;
    size_t    i;

    for (i = 0; i < MAX_INPUTBYTES; i++) {
        pattern_bytes[i] = (uint8_t) (i * 7 + (i >> 8));
        adpat_bytes[i]   = (uint8_t) (i * 13 + 5 + (i >> 8));
    }
    signal(SIGABRT, report_abort);
    for (i = 0; i < COUNT(scenarios); i++) {
        current = &scenarios[i];
        for (ways = max_ways; ways >= 1; ways /= 2) {
            hydro_internal_test_max_ways = ways;
            /* Without a seed, the library aborts if a scenario draws something when it shouldn't. */
            hydro_internal_test_rng_reset();
            failures_before = failures;
            current->replay();
            if (failures != failures_before) {
                printf("  in %s, with up to %d states at once\n", current->name, ways);
            }
        }
    }
    return report("test_vectors");
}

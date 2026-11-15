/*
 * How the KEM behaves: errors and wiping.
 * test_vectors.c checks the bytes they output.
 *
 * This includes the library to act as peers that don't follow the rules.
 * The public functions refuse to make what these peers would send.
 *
 * The arguments are the names of the tests to run. By default, all of them do.
 */

#define HYDRO_TEST_HOOKS       1
#define HYDRO_DEBUG_MISUSE     1
#define HYDRO_NO_PLATFORM_TRNG 1
#include "../hydrogen.c"

#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "check.h"
#include "watch.h"

#define TAGBYTES HYDRO_TAGBYTES
#define CTBYTES  HYDRO_INTERNAL_CTBYTES
#define EKBYTES  HYDRO_INTERNAL_EKBYTES
#define PKBYTES  HYDRO_KX_PUBLICKEYBYTES

#define COEFFICIENTS 768

#define BAD_LENGTHS(LEN) { 0, (LEN) - 1, (LEN) + 1, SIZE_MAX }

static const char    ctx[]         = "test_pq_";
static const uint8_t bad_suites[]  = { OTHER_SUITE_ID, 0, 0x81 }; /* the last two don't exist */

/* In every handshake, Alice is the Initiator and Bob is the Responder. */
static hydro_kx_keypair alice;
static hydro_kx_keypair bob;
static hydro_kx_keypair mallory;

static uint8_t message[20000];

static long at; /* Printed with the failures that follow */

static hydro_internal_rng saved_rng;

static void
save_rng(void)
{
    memcpy(&saved_rng, hydro_internal_rng_get(), sizeof saved_rng);
}

static bool
is_same_rng(void)
{
    return memcmp(&saved_rng, hydro_internal_rng_get(), sizeof saved_rng) == 0;
}

static void
restart_drbg(uint8_t n)
{
    uint8_t seed[HYDRO_SEEDBYTES];

    memset(seed, n, sizeof seed);
    hydro_internal_test_rng_reset();
    hydro_random_inject_entropy(seed, sizeof seed);
}

#define CHECK_WORKS(CALL)                \
    do {                                 \
        CHECK_AT((CALL) == 0, at);       \
        CHECK_AT(misuse_calls == 0, at); \
    } while (0)

#define CHECK_MISUSE(CODE, CALL)                                                     \
    do {                                                                             \
        save_rng();                                                                  \
        CHECK_AT((CALL) == -1, at);                                                  \
        CHECK_AT(misuse_calls == 1 && misuse_code == (int) HYDRO_MISUSE_##CODE, at); \
        misuse_calls = 0;                                                            \
        CHECK_AT(is_same_rng(), at);                                                 \
        CHECK_AT(restore_watched(), at);                                             \
    } while (0)

#define CHECK_REJECTED(CALL)             \
    do {                                 \
        CHECK_AT((CALL) == -1, at);      \
        CHECK_AT(misuse_calls == 0, at); \
        CHECK_AT(restore_watched(), at); \
    } while (0)

#define CHECK_REFUSED(CALL)          \
    do {                             \
        save_rng();                  \
        CHECK_REJECTED(CALL);        \
        CHECK_AT(is_same_rng(), at); \
    } while (0)

/*
 * A copy without anything after it, so that the sanitizers notice if too much is read.
 * Some are too short on purpose, and `volatile` prevents GCC from warning about them.
 */
static uint8_t *
copy_of(const uint8_t *in, size_t len)
{
    uint8_t *volatile copy = allocate(len);

    memcpy(copy, in, len);

    return copy;
}

static void
flip(void *mem, size_t offset)
{
    ((uint8_t *) mem)[offset] ^= (uint8_t) (1 << (offset % 8));
}

static void
make_kx_keypair(hydro_kx_keypair *kp, uint8_t n, uint32_t key_id)
{
    uint8_t seed[HYDRO_SEEDBYTES];

    memset(seed, n, sizeof seed);
    hydro_kx_keygen_deterministic(kp, seed);
    hydro_kx_set_key_id(kp, key_id);
}

static void
set_coefficient(uint8_t pk[PKBYTES], int i, unsigned int value)
{
    uint8_t *pair = &pk[HYDRO_HEADERBYTES + 3 * (i / 2)];

    if (i % 2 == 0) {
        pair[0] = (uint8_t) value;
        pair[1] = (uint8_t) ((pair[1] & 0xf0) | value >> 8);
    } else {
        pair[1] = (uint8_t) ((pair[1] & 0x0f) | (value & 0x0f) << 4);
        pair[2] = (uint8_t) (value >> 4);
    }
}

#define BAD_PKS      (COUNT(bad_suites) + 1)
#define BAD_KEYPAIRS (BAD_PKS + HYDRO_HEADERBYTES)

/* Public keys that nothing accepts: another suite, or a coefficient that is too large. */
static void
make_bad_pk(uint8_t bad[PKBYTES], const uint8_t pk[PKBYTES], size_t i)
{
    memcpy(bad, pk, PKBYTES);
    if (i < COUNT(bad_suites)) {
        bad[0] = bad_suites[i];
    } else {
        set_coefficient(bad, COEFFICIENTS - 1, 3329);
    }
}

static void
make_bad_keypair(hydro_kx_keypair *bad, const hydro_kx_keypair *kp, size_t i)
{
    memcpy(bad, kp, sizeof *bad);
    if (i < BAD_PKS) {
        make_bad_pk(bad->pk, kp->pk, i);
        memcpy(bad->sk.bytes, bad->pk, HYDRO_HEADERBYTES);
    } else {
        flip(bad->sk.bytes, i - BAD_PKS);
    }
}

#define HELLOBYTES 5
#define FRAMEBYTES (HELLOBYTES + TAGBYTES)
#define MSG_ID     7

static void
seal(hydro_session *tx, bool indexed, uint8_t frame[FRAMEBYTES])
{
    CHECK((indexed ? hydro_session_encrypt_at(tx, frame, FRAMEBYTES, "hello", HELLOBYTES, MSG_ID,
                                              NULL, 0)
                   : hydro_session_encrypt(tx, frame, FRAMEBYTES, "hello", HELLOBYTES, NULL,
                                           0)) == 0);
}

static struct {
    hydro_session_pending pending;
    hydro_session_pair    pair;
    size_t                peer_index;
    hydro_replay_window   window;
    uint64_t              bitmap[2];
    uint8_t               m[HELLOBYTES];
} adm;

static void
test_kx_keys(void)
{
    hydro_kx_keypair kp, kp2;
    size_t           i;

    hydro_kx_keygen(&kp);
    hydro_kx_keygen(&kp2);
    CHECK(memcmp(&kp.pk[HYDRO_HEADERBYTES], &kp2.pk[HYDRO_HEADERBYTES], EKBYTES) != 0);

    hydro_kx_set_key_id(&kp, 0x12345678);
    CHECK(kp.pk[0] == HYDRO_SUITE_ID && memcmp(&kp.pk[1], "\x78\x56\x34\x12", 4) == 0);
    CHECK(memcmp(kp.sk.bytes, kp.pk, HYDRO_HEADERBYTES) == 0);
    memcpy(&kp2, &kp, sizeof kp2);
    memset(kp2.pk, FILLER, sizeof kp2.pk);
    CHECK_WORKS(hydro_kx_sk_to_keypair(&kp2, &kp2.sk));
    CHECK(memcmp(&kp2, &kp, sizeof kp) == 0);

    watch(&kp2, sizeof kp2);
    CHECK_MISUSE(BAD_ARGUMENT, hydro_kx_sk_to_keypair(NULL, &kp.sk));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_kx_sk_to_keypair(&kp2, NULL));
    unwatch();
    for (i = 0; i < COUNT(bad_suites); i++) {
        at              = (long) i;
        kp2.sk.bytes[0] = bad_suites[i];
        watch(&kp2, sizeof kp2);
        expect_zeros(&kp2, sizeof kp2);
        CHECK_REJECTED(hydro_kx_sk_to_keypair(&kp2, &kp2.sk));
        unwatch();
    }
}

static void
test_kx_pk_validate(void)
{
    static const size_t bad_lengths[] = BAD_LENGTHS(PKBYTES);
    uint8_t             pk[PKBYTES];
    uint8_t            *short_pk = copy_of(bob.pk, 1);
    size_t              i;
    int                 c;

    for (i = 0; i < COUNT(bad_suites); i++) {
        at = -(long) i;
        make_bad_pk(pk, bob.pk, i);
        CHECK_REJECTED(hydro_kx_pk_validate(pk, PKBYTES));
    }
    memcpy(pk, bob.pk, sizeof pk);
    hydro_header_set_key_id(pk, HYDRO_KEY_ID_ANONYMOUS);
    for (c = 0; c < COEFFICIENTS; c++) {
        at = c;
        set_coefficient(pk, c, 3329);
        CHECK_REJECTED(hydro_kx_pk_validate(pk, PKBYTES));
        set_coefficient(pk, c, 3328);
        CHECK_WORKS(hydro_kx_pk_validate(pk, PKBYTES));
    }
    CHECK_MISUSE(BAD_ARGUMENT, hydro_kx_pk_validate(NULL, PKBYTES));
    for (i = 0; i < COUNT(bad_lengths); i++) {
        at = (long) i;
        CHECK_REFUSED(hydro_kx_pk_validate(short_pk, bad_lengths[i]));
    }
    free(short_pk);
}

static void
test_kem(void)
{
    hydro_session    a, b, c;
    hydro_kx_keypair other;
    uint8_t          packet[HYDRO_KEM_PACKETBYTES];
    uint8_t         *received;
    uint8_t          frame[FRAMEBYTES];
    uint8_t          m[HELLOBYTES];
    size_t           i;

    CHECK_WORKS(hydro_kem_encaps(&a, packet, ctx, bob.pk));
    received = copy_of(packet, sizeof packet);
    CHECK_WORKS(hydro_kem_decaps(&b, received, sizeof packet, ctx, &bob));
    CHECK(memcmp(&a, &b, sizeof a) == 0);
    free(received);

    seal(&a, false, frame);
    for (i = HYDRO_HEADERBYTES; i < sizeof packet; i++) {
        at = (long) i;
        flip(packet, i);
        CHECK_WORKS(hydro_kem_decaps(&b, packet, sizeof packet, ctx, &bob));
        CHECK_REJECTED(hydro_session_decrypt(&b, m, sizeof m, frame, sizeof frame, NULL, 0));
        flip(packet, i);
    }
    CHECK_WORKS(hydro_kem_decaps(&b, packet, sizeof packet, "test_pq-", &bob));
    CHECK_REJECTED(hydro_session_decrypt(&b, m, sizeof m, frame, sizeof frame, NULL, 0));
    make_kx_keypair(&other, 'x', hydro_header_key_id(bob.pk));
    CHECK_WORKS(hydro_kem_decaps(&b, packet, sizeof packet, ctx, &other));
    CHECK_REJECTED(hydro_session_decrypt(&b, m, sizeof m, frame, sizeof frame, NULL, 0));

    /* The end of the secret key is only used for ciphertexts that are not valid. */
    memcpy(&other, &bob, sizeof other);
    flip(other.sk.bytes, sizeof other.sk.bytes - 1);
    CHECK_WORKS(hydro_kem_decaps(&b, packet, sizeof packet, ctx, &other));
    CHECK_WORKS(hydro_session_decrypt(&b, m, sizeof m, frame, sizeof frame, NULL, 0));
    for (i = HYDRO_HEADERBYTES; i < sizeof packet; i += CTBYTES - 1) {
        at = (long) i;
        flip(packet, i);
        CHECK_WORKS(hydro_kem_decaps(&b, packet, sizeof packet, ctx, &bob));
        CHECK_WORKS(hydro_kem_decaps(&c, packet, sizeof packet, ctx, &other));
        CHECK_AT(memcmp(&b, &c, sizeof b) != 0, at);
        flip(packet, i);
    }
}

static void
test_kem_failures(void)
{
    static const size_t bad_lengths[] = BAD_LENGTHS(HYDRO_KEM_PACKETBYTES);
    hydro_session       session;
    hydro_kx_keypair    bad_kp;
    uint8_t             packet[HYDRO_KEM_PACKETBYTES];
    uint8_t             received[HYDRO_KEM_PACKETBYTES];
    uint8_t             bad_pk[PKBYTES];
    uint8_t            *short_packet;
    size_t              i;

    CHECK_WORKS(hydro_kem_encaps(&session, received, ctx, bob.pk));
    short_packet = copy_of(received, 1);
    memset(&session, FILLER, sizeof session);
    memset(packet, FILLER, sizeof packet);
    watch(&session, sizeof session);
    watch(packet, sizeof packet);
    for (i = 0; i < 4; i++) {
        hydro_session *const session_arg = i == 0 ? NULL : &session;
        uint8_t *const       packet_arg  = i == 1 ? NULL : packet;
        const char *const    ctx_arg     = i == 2 ? NULL : ctx;

        at = (long) i;
        CHECK_MISUSE(BAD_ARGUMENT, hydro_kem_encaps(session_arg, packet_arg, ctx_arg,
                                                    i == 3 ? NULL : bob.pk));
        CHECK_MISUSE(BAD_ARGUMENT, hydro_kem_decaps(session_arg, packet_arg, sizeof packet, ctx_arg,
                                                    i == 3 ? NULL : &bob));
    }
    for (i = 0; i < COUNT(bad_lengths); i++) {
        at = (long) i;
        CHECK_REFUSED(hydro_kem_decaps(&session, short_packet, bad_lengths[i], ctx, &bob));
    }
    free(short_packet);

    for (i = 0; i < BAD_PKS; i++) {
        at = (long) i;
        make_bad_pk(bad_pk, bob.pk, i);
        expect_zeros(&session, sizeof session);
        expect_zeros(packet, sizeof packet);
        CHECK_REJECTED(hydro_kem_encaps(&session, packet, ctx, bad_pk));
    }
    for (i = 0; i < BAD_KEYPAIRS; i++) {
        at = (long) i;
        make_bad_keypair(&bad_kp, &bob, i);
        memcpy(received, bad_kp.pk, HYDRO_HEADERBYTES);
        expect_zeros(&session, sizeof session);
        CHECK_REJECTED(hydro_kem_decaps(&session, received, sizeof received, ctx, &bad_kp));
    }
    memcpy(received, bob.pk, HYDRO_HEADERBYTES);
    for (i = 0; i < HYDRO_HEADERBYTES; i++) {
        at = (long) i;
        flip(received, i);
        expect_zeros(&session, sizeof session);
        CHECK_REJECTED(hydro_kem_decaps(&session, received, sizeof received, ctx, &bob));
        flip(received, i);
    }
    unwatch();
}

typedef struct test_case {
    const char *name;
    void (*run)(void);
} test_case;

static const test_case tests[] = {
    { "kx_keys", .run = test_kx_keys },
    { "kx_pk_validate", .run = test_kx_pk_validate },
    { "kem", .run = test_kem },
    { "kem_failures", .run = test_kem_failures },
};

static void
run_test(const test_case *test)
{
    const int before = failures;

    at = 0;
    restart_drbg(1);
    test->run();
    CHECK(misuse_calls == 0);
    misuse_calls = 0;
    unwatch();
    if (failures > before) {
        printf("The failures above are in the test \"%s\"\n", test->name);
    }
}

int
main(int argc, char *argv[])
{
    static const uint8_t seed[HYDRO_SEEDBYTES] = "What the tests use as messages";
    size_t               i;
    int                  j;

    hydro_random_buf_deterministic(message, sizeof message, seed);
    make_kx_keypair(&alice, 'a', 0xa11ce);
    make_kx_keypair(&bob, 'b', 0xb0b);
    make_kx_keypair(&mallory, 'm', 0xbad);
    restart_drbg(0); /* The tests use another seed, or they could make the same sessions again. */

    for (i = 0; i < COUNT(tests); i++) {
        for (j = 1; j < argc && strcmp(argv[j], tests[i].name) != 0; j++) {
        }
        if (argc == 1 || j < argc) {
            run_test(&tests[i]);
        }
    }
    return report("test_pq");
}

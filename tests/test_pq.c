/*
 * How the KEM, the handshakes and the signatures behave: errors, wiping, order of the steps, keyrings and faults.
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
#ifndef __SAFE_C__
#    include "../hydrogen.c"
#endif

#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "check.h"
#include "watch.h"

/* safecc rejects NULL where a pointer is required, and the tests do that on purpose. */
#ifdef __SAFE_C__
static void *
null(void)
{
    static void *volatile p;

    return p;
}
#    undef NULL
#    define NULL null()
#endif

#define TAGBYTES HYDRO_TAGBYTES
#define CTBYTES  HYDRO_INTERNAL_CTBYTES
#define EKBYTES  HYDRO_INTERNAL_EKBYTES
#define PKBYTES  HYDRO_KX_PUBLICKEYBYTES
#define UOVBYTES HYDRO_SIGN_PUBLICKEYBYTES

#define COEFFICIENTS 768

#define BAD_LENGTHS(LEN) { 0, (LEN) - 1, (LEN) + 1, SIZE_MAX }
#define BAD_COUNTS(SIZE) { 0, SIZE_MAX / (SIZE) + 1 }

static const char    ctx[]         = "test_pq_";
static const char    sign_ctx[]    = "test_uov";
static const uint8_t bad_suites[]  = { OTHER_SUITE_ID, 0, 0x81 }; /* the last two don't exist */
static const size_t  no_peer_index = SIZE_MAX;

/* In every handshake, Alice is the Initiator and Bob is the Responder. */
static hydro_kx_keypair alice;
static hydro_kx_keypair bob;
static hydro_kx_keypair mallory;

static hydro_sign_keypair signer;
static hydro_sign_keypair other_signer;

static uint8_t psk[HYDRO_KEYBYTES];
static uint8_t psk2[HYDRO_KEYBYTES]; /* In the run without a psk, for the patterns that need one */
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

static void
on_abort(int sig)
{
    (void) sig;
    _exit(misuse_code == (int) HYDRO_MISUSE_BAD_ARGUMENT ? 0 : 1);
}

#define CHECK_ABORTS(CALL)                                         \
    do {                                                           \
        const pid_t child  = fork();                               \
        int         status = -1;                                   \
                                                                   \
        if (child == 0) {                                          \
            misuse_code = 0;                                       \
            signal(SIGABRT, on_abort);                             \
            CALL;                                                  \
            _exit(1);                                              \
        }                                                          \
        CHECK(waitpid(child, &status, 0) == child && status == 0); \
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

/* The last position is always tried. */
static size_t
next_position(size_t i, size_t end, size_t step)
{
    return i < end - 1 && end - 1 - i < step ? end - 1 : i + step;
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
make_sign_keypair(hydro_sign_keypair *kp, uint8_t n, uint32_t key_id)
{
    uint8_t seed[HYDRO_SEEDBYTES];

    memset(seed, n, sizeof seed);
    hydro_sign_keygen_deterministic(kp, seed);
    hydro_sign_set_key_id(kp, key_id);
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

static void
check_traffic(hydro_session *tx, hydro_session *rx)
{
    uint8_t frame[FRAMEBYTES];
    uint8_t m[HELLOBYTES];

    seal(tx, false, frame);
    CHECK_WORKS(hydro_session_decrypt(rx, m, sizeof m, frame, sizeof frame, NULL, 0));
    CHECK_AT(memcmp(m, "hello", sizeof m) == 0, at);
    seal(tx, true, frame);
    CHECK_WORKS(hydro_session_decrypt_at(rx, m, sizeof m, frame, sizeof frame, MSG_ID, NULL, 0));
    CHECK_AT(memcmp(m, "hello", sizeof m) == 0, at);
}

static void
check_connection(const hydro_session_pair *a, const hydro_session_pair *b)
{
    hydro_session_pair a2 = *a;
    hydro_session_pair b2 = *b;

    CHECK_AT(memcmp(a->binding, b->binding, sizeof a->binding) == 0, at);
    check_traffic(&a2.tx, &b2.rx);
    check_traffic(&b2.tx, &a2.rx);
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
start_admission(const hydro_session_pending *pending)
{
    memset(&adm, FILLER, sizeof adm);
    memcpy(&adm.pending, pending, sizeof adm.pending);
    CHECK(hydro_replay_init(&adm.window, adm.bitmap, COUNT(adm.bitmap)) == 0);
}

static int
admit(bool indexed, const uint8_t frame[FRAMEBYTES])
{
    return indexed ? hydro_session_admit_at(&adm.pending, &adm.pair, &adm.peer_index, &adm.window,
                                            adm.m, sizeof adm.m, frame, FRAMEBYTES, MSG_ID, NULL, 0)
                   : hydro_session_admit(&adm.pending, &adm.pair, &adm.peer_index, adm.m,
                                         sizeof adm.m, frame, FRAMEBYTES, NULL, 0);
}

static void
check_not_admitted(const hydro_session_pending *pending, const hydro_session *tx)
{
    hydro_session tx2 = *tx;
    uint8_t       frame[FRAMEBYTES];
    int           indexed;

    for (indexed = 1; indexed >= 0; indexed--) {
        seal(&tx2, indexed, frame);
        start_admission(pending);
        watch(&adm, sizeof adm);
        expect_zeros(adm.m, sizeof adm.m);
        memcpy(expected_memory(&adm.peer_index, sizeof no_peer_index), &no_peer_index,
               sizeof no_peer_index);
        CHECK_REJECTED(admit(indexed, frame));
        unwatch();
    }
}

static void
check_admitted(const hydro_session_pending *pending, const hydro_session_pair *peer,
               size_t peer_index)
{
    hydro_session_pair peer2;
    uint8_t            frame[FRAMEBYTES];
    int                indexed;

    for (indexed = 0; indexed < 2; indexed++) {
        peer2 = *peer;
        seal(&peer2.tx, indexed, frame);
        start_admission(pending);
        CHECK_WORKS(admit(indexed, frame));
        CHECK_AT(memcmp(adm.m, "hello", sizeof adm.m) == 0, at);
        CHECK_AT(adm.peer_index == peer_index, at);
        check_connection(&peer2, &adm.pair);
    }
}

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

typedef enum kx_step {
    NONE,
    N_1,
    N_2,
    N_2_KEYRING,
    NK_1,
    NK_2,
    NK_2_KEYRING,
    NK_3,
    KK_1,
    KK_2,
    KK_2_KEYRING,
    KK_3,
    XX_1,
    XX_2,
    XX_3A,
    XX_3B,
    XX_4,
    XX_5,
    NN_1,
    NN_2,
    NN_3,
    KX_STEPS
} kx_step;

/* What a step takes. Everything before PSK is a pointer that can't be NULL. */
enum {
    STATE       = 1 << 0,
    SESSION     = 1 << 1,
    PAIR        = 1 << 2,
    PENDING     = 1 << 3,
    PACKET_OUT  = 1 << 4,
    PEER_PK_OUT = 1 << 5,
    PACKET      = 1 << 6,
    CTX         = 1 << 7,
    PEER_PK     = 1 << 8,
    STATIC_KP   = 1 << 9,
    PSK         = 1 << 10,
    PEER_COUNT  = 1 << 11,
    KP_COUNT    = 1 << 12,
    NEEDS_PSK   = 1 << 13
};

typedef struct step_info {
    const char  *name;
    hydro_role   role;
    kx_step      previous;   /* Where `state` comes from, or NONE if the step initializes it */
    kx_step      sender;     /* Where the packet it receives comes from */
    uint8_t      next;       /* state->step after it */
    size_t       packet_len;
    unsigned int uses;
} step_info;

#define INITIATOR HYDRO_ROLE_INITIATOR
#define RESPONDER HYDRO_ROLE_RESPONDER

static const step_info steps[KX_STEPS] = {
    [N_1]          = { "n_1", INITIATOR, NONE, NONE, 0, HYDRO_KX_N_PACKET1BYTES,
                       SESSION | PACKET_OUT | CTX | PSK | PEER_PK },
    [N_2]          = { "n_2", RESPONDER, NONE, N_1, 0, 0,
                       SESSION | PACKET | CTX | PSK | STATIC_KP },
    [N_2_KEYRING]  = { "n_2_keyring", RESPONDER, NONE, N_1, 0, 0,
                       SESSION | PACKET | CTX | PSK | STATIC_KP | KP_COUNT },
    [NK_1]         = { "nk_1", INITIATOR, NONE, NONE, 0x11, HYDRO_KX_NK_PACKET1BYTES,
                       STATE | PACKET_OUT | CTX | PSK | PEER_PK },
    [NK_2]         = { "nk_2", RESPONDER, NONE, NK_1, 0, HYDRO_KX_NK_PACKET2BYTES,
                       PENDING | PACKET_OUT | PACKET | CTX | PSK | STATIC_KP },
    [NK_2_KEYRING] = { "nk_2_keyring", RESPONDER, NONE, NK_1, 0, HYDRO_KX_NK_PACKET2BYTES,
                       PENDING | PACKET_OUT | PACKET | CTX | PSK | STATIC_KP | KP_COUNT },
    [NK_3]         = { "nk_3", INITIATOR, NK_1, NK_2, 0, 0, STATE | PAIR | PACKET },
    [KK_1]         = { "kk_1", INITIATOR, NONE, NONE, 0x21, HYDRO_KX_KK_PACKET1BYTES,
                       STATE | PACKET_OUT | CTX | PEER_PK | STATIC_KP },
    [KK_2]         = { "kk_2", RESPONDER, NONE, KK_1, 0, HYDRO_KX_KK_PACKET2BYTES,
                       PENDING | PACKET_OUT | PACKET | CTX | PEER_PK | STATIC_KP },
    [KK_2_KEYRING] = { "kk_2_keyring", RESPONDER, NONE, KK_1, 0, HYDRO_KX_KK_PACKET2BYTES,
                       PENDING | PACKET_OUT | PACKET | CTX | PEER_PK | STATIC_KP | PEER_COUNT |
                           KP_COUNT },
    [KK_3]         = { "kk_3", INITIATOR, KK_1, KK_2, 0, 0, STATE | PAIR | PACKET | STATIC_KP },
    [XX_1]         = { "xx_1", INITIATOR, NONE, NONE, 0x31, HYDRO_KX_XX_PACKET1BYTES,
                       STATE | PACKET_OUT | CTX | PSK },
    [XX_2]         = { "xx_2", RESPONDER, NONE, XX_1, 0x34, HYDRO_KX_XX_PACKET2BYTES,
                       STATE | PACKET_OUT | PACKET | CTX | PSK | STATIC_KP },
    [XX_3A]        = { "xx_3a", INITIATOR, XX_1, XX_2, 0x32, 0, STATE | PEER_PK_OUT | PACKET },
    [XX_3B]        = { "xx_3b", INITIATOR, XX_3A, NONE, 0x33, HYDRO_KX_XX_PACKET3BYTES,
                       STATE | PACKET_OUT | PEER_PK | STATIC_KP },
    [XX_4]         = { "xx_4", RESPONDER, XX_2, XX_3B, 0, HYDRO_KX_XX_PACKET4BYTES,
                       STATE | PENDING | PACKET_OUT | PEER_PK_OUT | PACKET | STATIC_KP },
    [XX_5]         = { "xx_5", INITIATOR, XX_3B, XX_4, 0, 0, STATE | PAIR | PACKET | STATIC_KP },
    [NN_1]         = { "nn_1", INITIATOR, NONE, NONE, 0x41, HYDRO_KX_NN_PACKET1BYTES,
                       STATE | PACKET_OUT | CTX | PSK | NEEDS_PSK },
    [NN_2]         = { "nn_2", RESPONDER, NONE, NN_1, 0, HYDRO_KX_NN_PACKET2BYTES,
                       PENDING | PACKET_OUT | PACKET | CTX | PSK | NEEDS_PSK },
    [NN_3]         = { "nn_3", INITIATOR, NN_1, NN_2, 0, 0, STATE | PAIR | PACKET | NEEDS_PSK }
};

typedef struct kx_outputs {
    hydro_kx_state        state;
    hydro_session         session;
    hydro_session_pair    pair;
    hydro_session_pending pending;
    uint8_t               packet[HYDRO_KX_KK_PACKET1BYTES]; /* The longest one */
    uint8_t               peer_pk[PKBYTES];
} kx_outputs;

typedef struct kx_args {
    hydro_kx_state         *state;
    hydro_session          *session;
    hydro_session_pair     *pair;
    hydro_session_pending  *pending;
    uint8_t                *packet_out;
    uint8_t                *peer_pk_out;
    const uint8_t          *packet;
    size_t                  packet_len;
    const char             *ctx;
    const uint8_t          *psk;
    const uint8_t          *peer_pk;
    size_t                  peer_count;
    const hydro_kx_keypair *static_kp;
    size_t                  kp_count;
} kx_args;

typedef struct kx_run {
    const uint8_t *psk;
    kx_outputs     after[KX_STEPS];
} kx_run;

static kx_outputs out;
static kx_run     first_run;
static kx_run     second_run;
static kx_run     run_without_psk;

static int
run_step(kx_step s, const kx_args *a)
{
    switch (s) {
    case N_1:
        return hydro_kx_n_1(a->session, a->packet_out, a->ctx, a->psk, a->peer_pk);
    case N_2:
        return hydro_kx_n_2(a->session, a->packet, a->packet_len, a->ctx, a->psk, a->static_kp);
    case N_2_KEYRING:
        return hydro_kx_n_2_keyring(a->session, a->packet, a->packet_len, a->ctx, a->psk,
                                    a->static_kp, a->kp_count);
    case NK_1:
        return hydro_kx_nk_1(a->state, a->packet_out, a->ctx, a->psk, a->peer_pk);
    case NK_2:
        return hydro_kx_nk_2(a->pending, a->packet_out, a->packet, a->packet_len, a->ctx, a->psk,
                             a->static_kp);
    case NK_2_KEYRING:
        return hydro_kx_nk_2_keyring(a->pending, a->packet_out, a->packet, a->packet_len, a->ctx,
                                     a->psk, a->static_kp, a->kp_count);
    case NK_3:
        return hydro_kx_nk_3(a->state, a->pair, a->packet, a->packet_len);
    case KK_1:
        return hydro_kx_kk_1(a->state, a->packet_out, a->ctx, a->peer_pk, a->static_kp);
    case KK_2:
        return hydro_kx_kk_2(a->pending, a->packet_out, a->packet, a->packet_len, a->ctx,
                             a->peer_pk, a->static_kp);
    case KK_2_KEYRING:
        return hydro_kx_kk_2_keyring(a->pending, a->packet_out, a->packet, a->packet_len, a->ctx,
                                     a->peer_pk, a->peer_count, a->static_kp, a->kp_count);
    case KK_3:
        return hydro_kx_kk_3(a->state, a->pair, a->packet, a->packet_len, a->static_kp);
    case XX_1:
        return hydro_kx_xx_1(a->state, a->packet_out, a->ctx, a->psk);
    case XX_2:
        return hydro_kx_xx_2(a->state, a->packet_out, a->packet, a->packet_len, a->ctx, a->psk,
                             a->static_kp);
    case XX_3A:
        return hydro_kx_xx_3a(a->state, a->peer_pk_out, a->packet, a->packet_len);
    case XX_3B:
        return hydro_kx_xx_3b(a->state, a->packet_out, a->peer_pk, a->static_kp);
    case XX_4:
        return hydro_kx_xx_4(a->state, a->pending, a->packet_out, a->peer_pk_out, a->packet,
                             a->packet_len, a->static_kp);
    case XX_5:
        return hydro_kx_xx_5(a->state, a->pair, a->packet, a->packet_len, a->static_kp);
    case NN_1:
        return hydro_kx_nn_1(a->state, a->packet_out, a->ctx, a->psk);
    case NN_2:
        return hydro_kx_nn_2(a->pending, a->packet_out, a->packet, a->packet_len, a->ctx, a->psk);
    case NN_3:
        return hydro_kx_nn_3(a->state, a->pair, a->packet, a->packet_len);
    default:
        return 1;
    }
}

static void
prepare(kx_args *a, const kx_run *run, kx_step s)
{
    const step_info *info         = &steps[s];
    const bool       is_initiator = info->role == INITIATOR;

    memset(&out, FILLER, sizeof out);
    if (info->previous != NONE) {
        memcpy(&out.state, &run->after[info->previous].state, sizeof out.state);
    }
    a->state       = &out.state;
    a->session     = &out.session;
    a->pair        = &out.pair;
    a->pending     = &out.pending;
    a->packet_out  = out.packet;
    a->peer_pk_out = out.peer_pk;
    a->packet      = run->after[info->sender].packet;
    a->packet_len  = steps[info->sender].packet_len;
    a->ctx         = ctx;
    a->psk         = run->psk == NULL && (info->uses & NEEDS_PSK) != 0 ? psk2 : run->psk;
    a->peer_pk     = is_initiator ? bob.pk : alice.pk;
    a->peer_count  = 1;
    a->static_kp   = is_initiator ? &alice : &bob;
    a->kp_count    = 1;
}

static void
play(kx_run *run, const uint8_t *run_psk)
{
    kx_args  a;
    uint8_t *received;
    kx_step  s;

    run->psk = run_psk;
    for (s = N_1; s < KX_STEPS; s++) {
        at = s;
        prepare(&a, run, s);
        received = copy_of(a.packet, a.packet_len);
        a.packet = received;
        CHECK_WORKS(run_step(s, &a));
        memcpy(&run->after[s], &out, sizeof out);
        free(received);
    }
}

static void
copy_outputs(kx_step s, kx_outputs *to, const kx_outputs *from)
{
    const unsigned int uses = steps[s].uses;

    if ((uses & STATE) != 0) {
        memcpy(&to->state, &from->state, sizeof to->state);
    }
    if ((uses & SESSION) != 0) {
        memcpy(&to->session, &from->session, sizeof to->session);
    }
    if ((uses & PAIR) != 0) {
        memcpy(&to->pair, &from->pair, sizeof to->pair);
    }
    if ((uses & PENDING) != 0) {
        memcpy(&to->pending, &from->pending, sizeof to->pending);
    }
    if ((uses & PEER_PK_OUT) != 0) {
        memcpy(to->peer_pk, from->peer_pk, sizeof to->peer_pk);
    }
    memcpy(to->packet, from->packet, steps[s].packet_len);
}

/* A step that fails after the checks of its arguments draws nothing and wipes the outputs, and `state` too if it can't be used again. */
static void
check_failure(kx_step s, const kx_args *a)
{
    static const kx_outputs zeros;

    watch(&out, sizeof out);
    copy_outputs(s, (kx_outputs *) (void *) expected_memory(&out, sizeof out), &zeros);
    if (s == NK_3 || s == KK_3 || s == XX_3A || s == NN_3) {
        memcpy(expected_memory(&out.state, sizeof out.state), &out.state, sizeof out.state);
    }
    save_rng();
    CHECK_REJECTED(run_step(s, a));
    CHECK_AT(is_same_rng(), at);
    unwatch();
}

/* `mem` is an argument of the step. A single wrong bit makes it fail. */
static void
check_flips(kx_step s, const kx_args *a, const char *name, void *mem, size_t len, size_t step)
{
    const int before = failures;
    size_t    i;

    for (i = 0; i < len; i = next_position(i, len, step)) {
        at = (long) i;
        flip(mem, i);
        check_failure(s, a);
        flip(mem, i);
    }
    if (failures > before) {
        printf("The failures above are for a wrong bit in the %s\n", name);
    }
}

static void
test_kx_outputs(kx_step s)
{
    const kx_outputs *after = &first_run.after[s];
    const uint8_t     next  = steps[s].next;
    kx_outputs        written;

    memset(&written, FILLER, sizeof written);
    copy_outputs(s, &written, after);
    CHECK(memcmp(&written, after, sizeof written) == 0);
    if ((steps[s].uses & STATE) != 0) {
        CHECK(next != 0 ? after->state.step == next
                        : is_filled(&after->state, 0, sizeof after->state));
        CHECK(s != XX_3A || is_filled(&after->state.eph_sk, 0, sizeof after->state.eph_sk));
    }
}

static void
test_kx_misuse(kx_step s)
{
    const step_info *info              = &steps[s];
    const size_t     packet_len        = steps[info->sender].packet_len;
    const size_t     bad_lengths[]     = BAD_LENGTHS(packet_len);
    const size_t     bad_kp_counts[]   = BAD_COUNTS(sizeof(hydro_kx_keypair));
    const size_t     bad_peer_counts[] = BAD_COUNTS(PKBYTES);
    kx_args          a, genuine;
    uint8_t         *short_packet;
    unsigned int     which;
    size_t           i;
    int              step;

    prepare(&genuine, &first_run, s);
    watch(&out, sizeof out);
    for (which = STATE; which <= PSK; which <<= 1) {
        if ((info->uses & which) == 0 || (which == PSK && (info->uses & NEEDS_PSK) == 0)) {
            continue;
        }
        at            = (long) which;
        a             = genuine;
        a.state       = which == STATE ? NULL : a.state;
        a.session     = which == SESSION ? NULL : a.session;
        a.pair        = which == PAIR ? NULL : a.pair;
        a.pending     = which == PENDING ? NULL : a.pending;
        a.packet_out  = which == PACKET_OUT ? NULL : a.packet_out;
        a.peer_pk_out = which == PEER_PK_OUT ? NULL : a.peer_pk_out;
        a.packet      = which == PACKET ? NULL : a.packet;
        a.ctx         = which == CTX ? NULL : a.ctx;
        a.peer_pk     = which == PEER_PK ? NULL : a.peer_pk;
        a.static_kp   = which == STATIC_KP ? NULL : a.static_kp;
        a.psk         = which == PSK ? NULL : a.psk;
        CHECK_MISUSE(BAD_ARGUMENT, run_step(s, &a));
    }

    a            = genuine;
    short_packet = copy_of(genuine.packet, 1);
    a.packet     = short_packet;
    for (i = 0; info->sender != NONE && i < COUNT(bad_lengths); i++) {
        at           = (long) i;
        a.packet_len = bad_lengths[i];
        CHECK_REFUSED(run_step(s, &a));
    }
    free(short_packet);

    for (i = 0; i < COUNT(bad_kp_counts); i++) {
        at = (long) i;
        a  = genuine;
        if ((info->uses & KP_COUNT) != 0) {
            a.kp_count = bad_kp_counts[i];
            CHECK_MISUSE(BAD_ARGUMENT, run_step(s, &a));
            a.kp_count = 1;
        }
        if ((info->uses & PEER_COUNT) != 0) {
            a.peer_count = bad_peer_counts[i];
            CHECK_MISUSE(BAD_ARGUMENT, run_step(s, &a));
        }
    }
    unwatch();

    for (step = 0; info->previous != NONE && step < 256; step++) {
        if (step != steps[info->previous].next) {
            at             = step;
            out.state.step = (uint8_t) step;
            watch(&out, sizeof out);
            CHECK_MISUSE(BAD_STATE, run_step(s, &genuine));
            unwatch();
        }
    }
}

static const uint8_t patterns[KX_STEPS] = { [N_1]  = HYDRO_INTERNAL_PATTERN_N,
                                            [NK_1] = HYDRO_INTERNAL_PATTERN_NK,
                                            [KK_1] = HYDRO_INTERNAL_PATTERN_KK,
                                            [XX_1] = HYDRO_INTERNAL_PATTERN_XX,
                                            [NN_1] = HYDRO_INTERNAL_PATTERN_NN };

/*
 * Replaces the packet that a step receives.
 * The new one comes from a peer that uses the right keys, but doesn't check anything.
 * `pk` is the public key it sends: a static one in xx_2 and xx_3b, an ephemeral one in first packets.
 */
static void
forge_packet(kx_args *a, kx_step s, uint8_t pattern, const uint8_t pk[PKBYTES])
{
    static uint8_t packet[sizeof out.packet];
    const kx_step  sender = steps[s].sender;
    const uint8_t *e_ek   = &pk[HYDRO_HEADERBYTES];
    hydro_session  hs;
    size_t         len = HYDRO_KEM_PACKETBYTES;

    if (sender == XX_1 || sender == NN_1) {
        hydro_internal_kx_psk_header(packet, a->psk);
        memcpy(&packet[HYDRO_HEADERBYTES], e_ek, EKBYTES);
        hydro_internal_kx_e_start(&hs, pattern, ctx, a->psk, packet);
        hydro_internal_kx_tag(&hs, &packet[HYDRO_HEADERBYTES + EKBYTES]);
    } else if (sender == XX_2) {
        const uint8_t *packet1 = first_run.after[XX_1].packet;

        hydro_internal_kx_e_start(&hs, HYDRO_INTERNAL_PATTERN_XX, ctx, psk, packet1);
        hydro_internal_kx_tag(&hs, packet);
        hydro_internal_kx_encaps_ephemeral(&hs, packet, &packet1[HYDRO_HEADERBYTES]);
        memcpy(&packet[CTBYTES], pk, PKBYTES);
        hydro_internal_kx_encrypt(&hs, &packet[CTBYTES], PKBYTES);
    } else if (sender == XX_3B) {
        hs = first_run.after[XX_3A].state.hs;
        hydro_internal_kx_encaps_static(&hs, packet, bob.pk);
        memcpy(&packet[CTBYTES], pk, PKBYTES);
        hydro_internal_kx_encrypt(&hs, &packet[CTBYTES], PKBYTES);
    } else {
        hydro_internal_kx_initiate(&hs, packet, pattern, ctx, a->psk, a->static_kp->pk);
        if (sender == KK_1) {
            memcpy(&packet[len], &alice.pk[1], HYDRO_INTERNAL_KEYIDBYTES);
            len += HYDRO_INTERNAL_KEYIDBYTES;
        }
        if (sender != N_1) {
            memcpy(&packet[len], e_ek, EKBYTES);
            len += EKBYTES;
        }
        hydro_internal_kx_encrypt(&hs, &packet[HYDRO_KEM_PACKETBYTES], len - HYDRO_KEM_PACKETBYTES);
    }
    a->packet = packet;
}

/* A step refuses the bad keys of its own application, even if the other side has the same ones. */
static void
test_kx_bad_keys(kx_step s)
{
    const unsigned int uses    = steps[s].uses;
    const uint8_t      pattern = patterns[steps[s].sender];
    kx_args            a, genuine;
    hydro_kx_keypair   bad_kp;
    uint8_t            bad_pk[PKBYTES];
    uint8_t            bad_psk[HYDRO_KEYBYTES];
    size_t             i;

    prepare(&genuine, &first_run, s);
    a     = genuine;
    a.psk = bad_psk;
    memcpy(bad_psk, psk, sizeof bad_psk);
    for (i = 0; (uses & PSK) != 0 && i < COUNT(bad_suites); i++) {
        at         = (long) i;
        bad_psk[0] = bad_suites[i];
        if (pattern != 0) {
            forge_packet(&a, s, pattern, mallory.pk);
        }
        check_failure(s, &a);
    }
    a         = genuine;
    a.peer_pk = bad_pk;
    for (i = 0; (uses & PEER_PK) != 0 && s != KK_2_KEYRING && i < BAD_PKS; i++) {
        at = (long) (100 + i);
        make_bad_pk(bad_pk, genuine.peer_pk, i);
        check_failure(s, &a);
    }
    a           = genuine;
    a.static_kp = &bad_kp;
    for (i = 0; (uses & STATIC_KP) != 0 && i < BAD_KEYPAIRS; i++) {
        at = (long) (200 + i);
        make_bad_keypair(&bad_kp, genuine.static_kp, i);
        if (pattern != 0) {
            forge_packet(&a, s, pattern, mallory.pk);
        }
        check_failure(s, &a);
    }
}

/* Authentic packets with a public key that is not valid, or that were made for another pattern. */
static void
test_kx_dishonest_peer(kx_step s)
{
    const kx_step sender  = steps[s].sender;
    const uint8_t pattern = patterns[sender];
    kx_args       a;
    uint8_t       bad_pk[PKBYTES];
    size_t        i;

    if (pattern == 0 && s != XX_3A && s != XX_4) {
        return;
    }
    prepare(&a, &first_run, s);
    /* Ephemeral keys don't have a header. */
    for (i = pattern != 0 ? COUNT(bad_suites) : 0; sender != N_1 && i < BAD_PKS; i++) {
        at = (long) i;
        make_bad_pk(bad_pk, mallory.pk, i);
        forge_packet(&a, s, pattern, bad_pk);
        check_failure(s, &a);
    }
    for (i = N_1; pattern != 0 && i < KX_STEPS; i++) {
        if (patterns[i] != 0 && patterns[i] != pattern) {
            at = (long) (100 + i);
            forge_packet(&a, s, patterns[i], mallory.pk);
            check_failure(s, &a);
        }
    }
    /* Another key ID than the one of the psk, with a tag that is right for it. */
    if (sender == XX_1 || sender == NN_1) {
        static uint8_t packet[HYDRO_KX_XX_PACKET1BYTES];
        hydro_session  hs;

        at = 200;
        memcpy(packet, first_run.after[sender].packet, sizeof packet);
        flip(packet, 1);
        hydro_internal_kx_e_start(&hs, pattern, ctx, a.psk, packet);
        hydro_internal_kx_tag(&hs, &packet[HYDRO_HEADERBYTES + EKBYTES]);
        a.packet = packet;
        check_failure(s, &a);
    }
    forge_packet(&a, s, pattern, mallory.pk);
    CHECK_WORKS(run_step(s, &a));
    CHECK(pattern != 0 || memcmp(out.peer_pk, mallory.pk, PKBYTES) == 0);
}

static void
test_kx_wrong_packets(kx_step s)
{
    const kx_run *const runs[] = { &first_run, &second_run, &run_without_psk };
    const kx_step       sender = steps[s].sender;
    kx_args             a;
    uint8_t             packet[sizeof out.packet];
    kx_step             other;
    size_t              i;

    if (sender == NONE) {
        return;
    }
    prepare(&a, &first_run, s);
    memcpy(packet, a.packet, sizeof packet);
    a.packet = packet;
    check_flips(s, &a, "header", packet, HYDRO_HEADERBYTES, 1);
    check_flips(s, &a, "packet", packet, a.packet_len, 11);
    /* The first ciphertext ends around there, and the key ID of kk_1 is just after it. */
    check_flips(s, &a, "middle", &packet[CTBYTES - 1],
                HYDRO_INTERNAL_MIN(a.packet_len - (CTBYTES - 1), 11), 1);
    check_flips(s, &a, "tag", &packet[a.packet_len - TAGBYTES - 1], TAGBYTES + 1, 1);

    /* Replies to something else, that have the right size. */
    for (i = 0; steps[s].previous != NONE && i < COUNT(runs); i++) {
        for (other = N_1; other < KX_STEPS; other++) {
            if (steps[other].packet_len == a.packet_len &&
                (i > 0 || steps[other].sender != steps[sender].sender)) {
                at       = -(long) (100 * i + (size_t) other);
                a.packet = runs[i]->after[other].packet;
                check_failure(s, &a);
            }
        }
    }
}

static void
test_kx_disagreements(kx_step s)
{
    const unsigned int uses   = steps[s].uses;
    const kx_step      sender = steps[s].sender;
    kx_args            a, genuine;
    hydro_kx_keypair   other_kp;
    char               other_ctx[HYDRO_CONTEXTBYTES];
    uint8_t            other_psk[HYDRO_KEYBYTES];
    uint8_t            other_pk[PKBYTES];
    size_t             i;

    prepare(&genuine, &first_run, s);
    a = genuine;
    if (s == KK_2 || s == XX_3B) {
        memcpy(other_pk, genuine.peer_pk, sizeof other_pk);
        a.peer_pk = other_pk;
        check_flips(s, &a, "public key", other_pk, s == KK_2 ? HYDRO_HEADERBYTES : PKBYTES, 1);
        a = genuine;
    }
    if (sender == NONE) {
        return;
    }
    if ((uses & CTX) != 0) {
        memcpy(other_ctx, ctx, sizeof other_ctx);
        a.ctx = other_ctx;
        check_flips(s, &a, "context", other_ctx, sizeof other_ctx, 1);
        a = genuine;
    }
    if ((uses & PSK) != 0) {
        memcpy(other_psk, psk, sizeof other_psk);
        a.psk = other_psk;
        check_flips(s, &a, "PSK", other_psk, sizeof other_psk, 1);
        if ((uses & NEEDS_PSK) == 0) {
            at    = -1;
            a.psk = NULL;
            check_failure(s, &a);
        }
        at       = -2;
        a.psk    = psk;
        a.packet = run_without_psk.after[sender].packet;
        check_failure(s, &a);
        a = genuine;
    }
    /* Bob only says which key he has in xx_2. */
    if ((uses & STATIC_KP) != 0 && s != XX_2) {
        a.static_kp = &other_kp;
        for (i = 1; i < HYDRO_HEADERBYTES; i++) {
            at = -(long) (10 + i);
            memcpy(&other_kp, genuine.static_kp, sizeof other_kp);
            flip(other_kp.pk, i);
            flip(other_kp.sk.bytes, i);
            check_failure(s, &a);
        }
        at = -3;
        make_kx_keypair(&other_kp, 'x', hydro_header_key_id(genuine.static_kp->pk));
        check_failure(s, &a);
    }
}

/*
 * `out` is what a Responder just did with the first packet of the first run.
 * That packet was already received, so this must be a new session, except in N that has a single packet.
 */
static void
check_completes(kx_step s, size_t peer_index)
{
    kx_step    finish;
    kx_outputs response;
    kx_args    a;

    for (finish = N_1; finish < KX_STEPS && steps[finish].previous != steps[s].sender; finish++) {
    }
    memcpy(&response, &out, sizeof response);
    if (steps[s].sender == N_1) {
        CHECK_AT(memcmp(&first_run.after[N_1].session, &response.session,
                        sizeof response.session) == 0,
                 at);
        return;
    }
    prepare(&a, &first_run, finish);
    a.packet = response.packet;
    CHECK_WORKS(run_step(finish, &a));
    check_admitted(&response.pending, &out.pair, peer_index);
    check_not_admitted(&response.pending, &first_run.after[finish].pair.tx);
}

static void
test_kx_sessions(void)
{
    static const kx_step last_steps[][2] = { { NK_2, NK_3 }, { KK_2, KK_3 }, { XX_4, XX_5 },
                                             { NN_2, NN_3 } };
    const kx_run *const  runs[]          = { &run_without_psk, &first_run, &second_run };
    kx_args              a;
    size_t               i, j;

    for (i = 0; i < COUNT(runs) - 1; i++) {
        const kx_outputs *after = runs[i]->after;
        const kx_outputs *other = runs[i + 1]->after;

        at = (long) (10 * i);
        CHECK(memcmp(&after[N_1].session, &after[N_2].session, sizeof(hydro_session)) == 0);
        CHECK(memcmp(&after[N_1].session, &after[N_2_KEYRING].session, sizeof(hydro_session)) == 0);
        for (j = 0; j < COUNT(last_steps); j++) {
            const kx_step                reply   = last_steps[j][0];
            const kx_step                finish  = last_steps[j][1];
            const hydro_session_pending *pending = &after[reply].pending;

            at = (long) (10 * i + j + 1);
            check_admitted(pending, &after[finish].pair, reply == KK_2 ? 0 : no_peer_index);
            check_not_admitted(pending, &other[finish].pair.tx);
        }
    }
    for (j = 0; j < COUNT(last_steps); j++) {
        const kx_step reply = last_steps[j][0];

        if (steps[reply].previous == NONE) {
            at = (long) (100 + j);
            prepare(&a, &first_run, reply);
            CHECK_WORKS(run_step(reply, &a));
            check_completes(reply, reply == KK_2 ? 0 : no_peer_index);
        }
    }
}

/* Bob has several keys, and most of the entries have the header of the right one. */
static void
test_kx_server_keyring(kx_step s)
{
    static hydro_kx_keypair kps[BAD_KEYPAIRS + 3];
    const size_t            last       = COUNT(kps) - 1;
    const size_t            peer_index = s == KK_2_KEYRING ? 0 : no_peer_index;
    kx_args                 a;
    size_t                  i;

    if ((steps[s].uses & KP_COUNT) == 0) {
        return;
    }
    memcpy(&kps[0], &mallory, sizeof kps[0]);
    make_kx_keypair(&kps[1], 'x', hydro_header_key_id(bob.pk));
    for (i = 0; i < BAD_KEYPAIRS; i++) {
        make_bad_keypair(&kps[2 + i], &bob, i);
    }
    memcpy(&kps[last], &bob, sizeof bob);

    prepare(&a, &first_run, s);
    a.static_kp = kps;
    a.kp_count  = last;
    check_failure(s, &a);
    a.kp_count = last + 1;
    CHECK_WORKS(run_step(s, &a));
    check_completes(s, peer_index);

    prepare(&a, &first_run, s);
    memcpy(&kps[0], &bob, sizeof bob);
    a.static_kp = kps;
    a.kp_count  = last;
    CHECK_WORKS(run_step(s, &a));
    check_completes(s, peer_index);
}

#define PEERS 5

/*
 * Bob looks for the client that sent `packet1`. The result is in `out`.
 * `last_pk` can be NULL.
 * The keys of the other clients are not valid, and he has to find the right one anyway.
 */
static void
look_for_peer(const uint8_t *packet1, size_t position, const uint8_t pk[PKBYTES],
              const uint8_t *last_pk)
{
    static uint8_t   pks[PEERS * PKBYTES];
    hydro_kx_keypair stranger;
    kx_args          a;
    size_t           i;

    for (i = 0; i < PEERS; i++) {
        make_kx_keypair(&stranger, (uint8_t) i, (uint32_t) (100 + i));
        make_bad_pk(&pks[i * PKBYTES], stranger.pk, COUNT(bad_suites));
    }
    memcpy(&pks[position * PKBYTES], pk, PKBYTES);
    if (last_pk != NULL) {
        memcpy(&pks[(PEERS - 1) * PKBYTES], last_pk, PKBYTES);
    }
    prepare(&a, &first_run, KK_2_KEYRING);
    a.packet     = packet1;
    a.peer_pk    = pks;
    a.peer_count = PEERS;
    CHECK_WORKS(run_step(KK_2_KEYRING, &a));
}

/* Nobody can use the reply to a client that was not found, not even with the right keys. */
static void
check_miss(const hydro_kx_state *state, const hydro_kx_keypair *client)
{
    const hydro_session_pending pending = out.pending;
    hydro_kx_state              state2  = *state;

    CHECK_AT(pending.peer_found == 0 && pending.peer_index == 0, at);
    CHECK_REJECTED(
        hydro_kx_kk_3(&state2, &out.pair, out.packet, HYDRO_KX_KK_PACKET2BYTES, client));
    check_not_admitted(&pending, &pending.rx);
}

static void
test_kx_client_keyring(void)
{
    const uint8_t        *packet1 = first_run.after[KK_1].packet;
    const hydro_kx_state *state   = &first_run.after[KK_1].state;
    hydro_kx_state        state2  = *state;
    hydro_kx_keypair      other;
    uint8_t               pk[PKBYTES];
    size_t                i;

    for (i = 0; i < PEERS; i++) {
        at = (long) i;
        look_for_peer(packet1, i, alice.pk, NULL);
        check_completes(KK_2_KEYRING, i);
    }
    for (i = 0; i < HYDRO_HEADERBYTES; i++) {
        at = (long) (10 + i);
        memcpy(pk, alice.pk, sizeof pk);
        flip(pk, i);
        look_for_peer(packet1, 1, pk, alice.pk);
        check_completes(KK_2_KEYRING, PEERS - 1);
    }

    /* A miss draws as much as a match. */
    at = 20;
    restart_drbg(1);
    look_for_peer(packet1, 0, alice.pk, NULL);
    save_rng();
    restart_drbg(1);
    look_for_peer(packet1, 0, mallory.pk, NULL);
    CHECK(is_same_rng());
    check_miss(state, &alice);

    /* The first entry with the right header is the only one that is used, even if it's a bad one. */
    at = 21;
    make_bad_pk(pk, alice.pk, COUNT(bad_suites));
    look_for_peer(packet1, 1, pk, alice.pk);
    check_miss(state, &alice);
    at = 22;
    make_kx_keypair(&other, 'x', hydro_header_key_id(alice.pk));
    look_for_peer(packet1, 1, alice.pk, other.pk);
    check_completes(KK_2_KEYRING, 1);
    at = 23;
    look_for_peer(packet1, 1, other.pk, alice.pk);
    CHECK(out.pending.peer_found == 1 && out.pending.peer_index == 1);
    CHECK_REJECTED(hydro_kx_kk_3(&state2, &out.pair, out.packet, HYDRO_KX_KK_PACKET2BYTES, &alice));
}

/* Clients without a key ID can use kk_2, but not a keyring. */
static void
test_kx_anonymous_client(void)
{
    hydro_kx_keypair      anonymous;
    hydro_kx_state        state;
    hydro_session_pending pending;
    hydro_session_pair    pair;
    uint8_t               packet1[HYDRO_KX_KK_PACKET1BYTES];
    uint8_t               packet2[HYDRO_KX_KK_PACKET2BYTES];

    memcpy(&anonymous, &alice, sizeof anonymous);
    hydro_kx_set_key_id(&anonymous, HYDRO_KEY_ID_ANONYMOUS);
    CHECK_WORKS(hydro_kx_kk_1(&state, packet1, ctx, bob.pk, &anonymous));
    look_for_peer(packet1, 0, anonymous.pk, NULL);
    check_miss(&state, &anonymous);
    CHECK_WORKS(hydro_kx_kk_2(&pending, packet2, packet1, sizeof packet1, ctx, anonymous.pk, &bob));
    CHECK_WORKS(hydro_kx_kk_3(&state, &pair, packet2, sizeof packet2, &anonymous));
    check_admitted(&pending, &pair, 0);
}

typedef enum sign_form { SIGN, SIGN_STREAM, SIGN_EXPANDED, SIGN_FORMS } sign_form;

typedef enum verify_form { VERIFY, VERIFY_STREAM, VERIFY_EXPANDED, VERIFY_FORMS } verify_form;

/* Too large for the stack. */
static hydro_sign_pk_expanded exp_pk;
static hydro_sign_sk_expanded exp_sk;
static hydro_sign_keypair     sign_kp;
static uint8_t                sign_pks[4 * UOVBYTES];

static void
stream(hydro_sign_state *state, const uint8_t *m, size_t mlen, const char *stream_ctx)
{
    const size_t step = mlen / 3 + 1;
    size_t       i;

    CHECK(hydro_sign_init(state, stream_ctx) == 0);
    for (i = 0; i < mlen; i += step) {
        CHECK(hydro_sign_update(state, &m[i], mlen - i < step ? mlen - i : step) == 0);
    }
}

static int
sign_as(sign_form how, uint8_t csig[HYDRO_SIGN_BYTES], const uint8_t *m, size_t mlen)
{
    hydro_sign_state state;
    int              ret;

    switch (how) {
    case SIGN:
        return hydro_sign_create(csig, m, mlen, sign_ctx, &signer.sk);
    case SIGN_STREAM:
        stream(&state, m, mlen, sign_ctx);
        ret = hydro_sign_final_create(&state, csig, &signer.sk);
        CHECK_AT(is_filled(&state, 0, sizeof state), at);
        return ret;
    default:
        return hydro_sign_create_expanded(csig, m, mlen, sign_ctx, &exp_sk);
    }
}

static int
verify_as(verify_form how, const uint8_t csig[HYDRO_SIGN_BYTES], const uint8_t *m, size_t mlen,
          const char *verify_ctx, const uint8_t pk[UOVBYTES])
{
    static hydro_sign_pk_expanded expanded;
    hydro_sign_state              state;
    int                           ret;

    switch (how) {
    case VERIFY:
        return hydro_sign_verify(csig, HYDRO_SIGN_BYTES, m, mlen, verify_ctx, pk);
    case VERIFY_STREAM:
        stream(&state, m, mlen, verify_ctx);
        ret = hydro_sign_final_verify(&state, csig, HYDRO_SIGN_BYTES, pk);
        CHECK_AT(is_filled(&state, 0, sizeof state), at);
        return ret;
    default:
        if (hydro_sign_expand_pk(&expanded, pk) != 0) {
            return -1;
        }
        return hydro_sign_verify_expanded(csig, HYDRO_SIGN_BYTES, m, mlen, verify_ctx, &expanded);
    }
}

static void
check_signature(const uint8_t csig[HYDRO_SIGN_BYTES], const uint8_t *m, size_t mlen,
                const uint8_t pk[UOVBYTES])
{
    verify_form how;

    for (how = VERIFY; how < VERIFY_FORMS; how++) {
        CHECK_WORKS(verify_as(how, csig, m, mlen, sign_ctx, pk));
    }
}

static void
check_no_signature(const uint8_t csig[HYDRO_SIGN_BYTES], const uint8_t *m, size_t mlen,
                   const uint8_t pk[UOVBYTES])
{
    verify_form how;

    for (how = VERIFY; how < VERIFY_FORMS; how++) {
        CHECK_REJECTED(verify_as(how, csig, m, mlen, sign_ctx, pk));
    }
}

static void
test_sign_forms(void)
{
    static const size_t lengths[] = { 0, 1, 127, 128, 8191, 8192, 8193, sizeof message };
    uint8_t             csig[HYDRO_SIGN_BYTES + 1];
    sign_form           how;
    size_t              i;

    CHECK_WORKS(hydro_sign_expand_sk(&exp_sk, &signer.sk));
    for (i = 0; i < COUNT(lengths); i++) {
        const uint8_t *m = lengths[i] > 0 ? message : NULL;

        at = (long) lengths[i];
        for (how = SIGN; how < SIGN_FORMS; how++) {
            csig[HYDRO_SIGN_BYTES] = FILLER;
            CHECK_WORKS(sign_as(how, csig, m, lengths[i]));
            CHECK_AT(csig[HYDRO_SIGN_BYTES] == FILLER, at);
            check_signature(csig, m, lengths[i], signer.pk);
        }
    }
}

static void
test_sign_forgeries(void)
{
    static uint8_t m[8200];
    static uint8_t pk[UOVBYTES];
    static char    other_ctx[HYDRO_CONTEXTBYTES];
    static uint8_t csig[HYDRO_SIGN_BYTES];
    /* Not every bit of the message and of P3 is tried, that would take too long. */
    static const struct {
        void  *mem;
        size_t len;
        size_t step;
    } inputs[] = {
        { csig, sizeof csig, 1 },
        { m, sizeof m, 777 },
        { other_ctx, sizeof other_ctx, 1 },
        { pk, HYDRO_INTERNAL_UOV_PK_P3, 1 },
        { &pk[HYDRO_INTERNAL_UOV_PK_P3], sizeof pk - HYDRO_INTERNAL_UOV_PK_P3, 7977 },
    };
    size_t input, bit;
    int    n = 0;

    memcpy(m, message, sizeof m);
    memcpy(pk, signer.pk, sizeof pk);
    memcpy(other_ctx, sign_ctx, sizeof other_ctx);
    CHECK_WORKS(hydro_sign_create(csig, m, sizeof m, sign_ctx, &signer.sk));
    for (input = 0; input < COUNT(inputs); input++) {
        uint8_t *const mem  = inputs[input].mem;
        const size_t   bits = 8 * inputs[input].len;

        for (bit = 0; bit < bits; bit = next_position(bit, bits, inputs[input].step)) {
            at = (long) (1000000 * input + bit);
            mem[bit / 8] ^= (uint8_t) (1 << (bit % 8));
            CHECK_REJECTED(verify_as((verify_form) (n++ % VERIFY_FORMS), csig, m, sizeof m,
                                     other_ctx, pk));
            mem[bit / 8] ^= (uint8_t) (1 << (bit % 8));
        }
    }
    check_no_signature(csig, m, sizeof m - 1, pk);
    check_no_signature(csig, message, sizeof m + 1, pk);
    check_no_signature(csig, m, sizeof m, other_signer.pk);
    check_signature(csig, m, sizeof m, pk);

    /* The key ID is a part of what is signed. */
    flip(csig, 1);
    flip(pk, 1);
    check_no_signature(csig, m, sizeof m, pk);
}

static void
test_sign_keys(void)
{
    static const size_t       corrupted[] = { 0, 5, 36, 37, 68 };
    static hydro_sign_keypair renamed;
    hydro_sign_secret_key     sk;
    uint8_t                   csig[HYDRO_SIGN_BYTES];
    size_t                    i;

    hydro_sign_keygen(&sign_kp);
    hydro_sign_keygen(&renamed);
    CHECK(memcmp(&sign_kp.pk[HYDRO_HEADERBYTES], &renamed.pk[HYDRO_HEADERBYTES],
                 HYDRO_INTERNAL_UOV_PKSEEDBYTES) != 0);

    memcpy(&renamed, &signer, sizeof renamed);
    hydro_sign_set_key_id(&renamed, 0x12345678);
    CHECK(renamed.pk[0] == HYDRO_SUITE_ID && memcmp(&renamed.pk[1], "\x78\x56\x34\x12", 4) == 0);
    CHECK(memcmp(renamed.sk.bytes, renamed.pk, HYDRO_HEADERBYTES) == 0);
    memcpy(&sign_kp, &renamed, sizeof sign_kp);
    memset(sign_kp.pk, FILLER, sizeof sign_kp.pk);
    CHECK_WORKS(hydro_sign_sk_to_keypair(&sign_kp, &sign_kp.sk));
    CHECK(memcmp(&sign_kp, &renamed, sizeof sign_kp) == 0);

    for (i = 0; i < COUNT(corrupted); i++) {
        at = (long) corrupted[i];
        memcpy(&sk, &signer.sk, sizeof sk);
        flip(sk.bytes, corrupted[i]);
        memcpy(&sign_kp.sk, &sk, sizeof sk);
        watch(&sign_kp, sizeof sign_kp);
        watch(&exp_sk, sizeof exp_sk);
        expect_zeros(&sign_kp, sizeof sign_kp);
        CHECK_REJECTED(hydro_sign_sk_to_keypair(&sign_kp, &sign_kp.sk));
        expect_zeros(&exp_sk, sizeof exp_sk);
        CHECK_REJECTED(hydro_sign_expand_sk(&exp_sk, &sk));
        unwatch();
        /* The digest of a secret key is not checked before signing. */
        if (corrupted[i] > 0) {
            CHECK_WORKS(hydro_sign_create(csig, message, 100, sign_ctx, &sk));
            CHECK_REJECTED(verify_as(VERIFY, csig, message, 100, sign_ctx, signer.pk));
        }
    }
}

static void
test_sign_other_suites(void)
{
    hydro_sign_secret_key sk;
    hydro_sign_state      state;
    uint8_t               msg_digest[HYDRO_INTERNAL_UOV_MSGDIGESTBYTES];
    uint8_t               csig[HYDRO_SIGN_BYTES];
    uint8_t               forged[HYDRO_SIGN_BYTES];
    size_t                i;

    hydro_internal_sign_hash(msg_digest, message, 100, sign_ctx);
    CHECK(hydro_internal_uov_create(csig, signer.sk.bytes, msg_digest, NULL) >= 0);
    check_signature(csig, message, 100, signer.pk);

    CHECK_WORKS(hydro_sign_expand_sk(&exp_sk, &signer.sk));
    memcpy(&sign_kp, &signer, sizeof sign_kp);
    memcpy(&sk, &signer.sk, sizeof sk);
    for (i = 0; i < COUNT(bad_suites); i++) {
        at               = (long) i;
        sk.bytes[0]      = bad_suites[i];
        exp_sk.header[0] = bad_suites[i];
        stream(&state, message, 100, sign_ctx);
        watch(csig, sizeof csig);
        watch(&state, sizeof state);
        expect_zeros(csig, sizeof csig);
        CHECK_REJECTED(hydro_sign_create(csig, message, 100, sign_ctx, &sk));
        expect_zeros(csig, sizeof csig);
        expect_zeros(&state, sizeof state);
        CHECK_REJECTED(hydro_sign_final_create(&state, csig, &sk));
        expect_zeros(csig, sizeof csig);
        CHECK_REJECTED(hydro_sign_create_expanded(csig, message, 100, sign_ctx, &exp_sk));
        unwatch();

        /* This signature would be valid if keys of another suite were. */
        CHECK(hydro_internal_uov_create(forged, sk.bytes, msg_digest, NULL) >= 0);
        sign_kp.pk[0] = bad_suites[i];
        check_no_signature(forged, message, 100, sign_kp.pk);
        CHECK_WORKS(hydro_sign_expand_pk(&exp_pk, signer.pk));
        exp_pk.header[0] = bad_suites[i];
        CHECK_REJECTED(hydro_sign_verify_expanded(forged, sizeof forged, message, 100, sign_ctx,
                                                  &exp_pk));
        watch(&exp_pk, sizeof exp_pk);
        expect_zeros(&exp_pk, sizeof exp_pk);
        CHECK_REJECTED(hydro_sign_expand_pk(&exp_pk, sign_kp.pk));
        unwatch();
    }
}

/*
 * A bit flipped in a signature changes all the equations.
 * Here, all of them are right but one.
 *
 * Signatures made with a wrong vinegar variable are valid, but they must not be released.
 */
static void
test_sign_almost_valid(void)
{
    const uint8_t *const sk = signer.sk.bytes;
    uint8_t              msg_digest[HYDRO_INTERNAL_UOV_MSGDIGESTBYTES];
    uint8_t              csig[HYDRO_SIGN_BYTES];
    uint8_t *const       salt = &csig[HYDRO_INTERNAL_UOV_SIG_SALT];
    uint8_t              y[HYDRO_INTERNAL_GFVEC_BYTES];
    uint8_t              v[HYDRO_INTERNAL_UOV_VBYTES];
    const size_t         none = sizeof y + sizeof v;
    uint8_t              counter;
    size_t               wrong;

    hydro_internal_sign_hash(msg_digest, message, 100, sign_ctx);
    memcpy(csig, signer.pk, HYDRO_HEADERBYTES);
    for (wrong = 0; wrong <= none; wrong++) {
        at = (long) wrong;
        hydro_random_buf(salt, HYDRO_INTERNAL_UOV_SALTBYTES);
        hydro_internal_uov_target(y, sk, &sk[HYDRO_INTERNAL_UOV_SK_DIGEST], msg_digest, salt);
        if (wrong < sizeof y) {
            flip(y, wrong);
        }
        counter = 0xff;
        do {
            counter++;
            hydro_internal_uov_vinegar(v, sk, msg_digest, salt, counter);
            if (wrong >= sizeof y && wrong < none) {
                flip(v, wrong - sizeof y);
            }
        } while (hydro_internal_uov_attempt(&csig[HYDRO_INTERNAL_UOV_SIG_W], y, v,
                                            &sk[HYDRO_INTERNAL_UOV_SK_SEED]) != 1U);
        CHECK_AT(hydro_internal_uov_check(csig, sk, msg_digest, counter) ==
                     (wrong == none ? 1U : 0U), at);
        if (wrong < sizeof y) {
            check_no_signature(csig, message, 100, signer.pk);
        } else {
            CHECK_WORKS(verify_as(VERIFY, csig, message, 100, sign_ctx, signer.pk));
        }
    }
}

/* Keys that have the same ID as the right one are tried too, wherever they are. */
static void
test_sign_keyring(void)
{
    hydro_sign_state after_message, state;
    uint8_t          csig[HYDRO_SIGN_BYTES];
    size_t           position, i;

    CHECK_WORKS(hydro_sign_create(csig, message, 100, sign_ctx, &signer.sk));
    stream(&after_message, message, 100, sign_ctx);
    make_sign_keypair(&sign_kp, 'x', hydro_header_key_id(signer.pk));
    for (position = 0; position <= 4; position++) {
        const int ret = position < 4 ? 0 : -1;

        at = (long) position;
        for (i = 0; i < 4; i++) {
            memcpy(&sign_pks[i * UOVBYTES], i % 2 == 0 ? sign_kp.pk : other_signer.pk, UOVBYTES);
        }
        memcpy(&sign_pks[UOVBYTES], signer.pk, UOVBYTES);
        sign_pks[UOVBYTES] = OTHER_SUITE_ID;
        if (position < 4) {
            memcpy(&sign_pks[position * UOVBYTES], signer.pk, UOVBYTES);
        }
        CHECK_AT(hydro_sign_verify_keyring(csig, sizeof csig, message, 100, sign_ctx, sign_pks,
                                           4) == ret, at);
        state = after_message;
        CHECK_AT(hydro_sign_final_verify_keyring(&state, csig, sizeof csig, sign_pks, 4) == ret,
                 at);
        if (position > 0 && position < 4) {
            CHECK_REJECTED(hydro_sign_verify_keyring(csig, sizeof csig, message, 100, sign_ctx,
                                                     sign_pks, position));
        }
    }
}

static void
test_sign_misuse(void)
{
    static const size_t  bad_lengths[] = BAD_LENGTHS(HYDRO_SIGN_BYTES);
    static const size_t  bad_counts[]  = BAD_COUNTS(UOVBYTES);
    const size_t         siglen        = HYDRO_SIGN_BYTES;
    const uint8_t *const pk            = signer.pk;
    hydro_sign_state     state;
    uint8_t              csig[HYDRO_SIGN_BYTES];
    uint8_t             *short_csig;
    size_t               i;

    CHECK_WORKS(hydro_sign_create(csig, "m", 1, sign_ctx, &signer.sk));
    CHECK_WORKS(hydro_sign_expand_pk(&exp_pk, pk));
    CHECK_WORKS(hydro_sign_expand_sk(&exp_sk, &signer.sk));
    short_csig = copy_of(csig, 1);
    stream(&state, message, 100, sign_ctx);
    watch(csig, sizeof csig);
    watch(&state, sizeof state);
    watch(&sign_kp, sizeof sign_kp);
    watch(&exp_pk, sizeof exp_pk);
    watch(&exp_sk, sizeof exp_sk);

    for (i = 0; i < 4; i++) {
        uint8_t *const                     s   = i == 0 ? NULL : csig;
        const char *const                  m   = i == 1 ? NULL : "m";
        const char *const                  c   = i == 2 ? NULL : sign_ctx;
        const hydro_sign_secret_key *const sk  = i == 3 ? NULL : &signer.sk;
        const uint8_t *const               pks = i == 3 ? NULL : pk;

        at = (long) i;
        CHECK_MISUSE(BAD_ARGUMENT, hydro_sign_create(s, m, 1, c, sk));
        CHECK_MISUSE(BAD_ARGUMENT, hydro_sign_create_expanded(s, m, 1, c, i == 3 ? NULL : &exp_sk));
        CHECK_MISUSE(BAD_ARGUMENT, hydro_sign_verify(s, siglen, m, 1, c, pks));
        CHECK_MISUSE(BAD_ARGUMENT, hydro_sign_verify_keyring(s, siglen, m, 1, c, pks, 1));
        CHECK_MISUSE(BAD_ARGUMENT,
                     hydro_sign_verify_expanded(s, siglen, m, 1, c, i == 3 ? NULL : &exp_pk));
    }
    for (i = 0; i < 3; i++) {
        hydro_sign_state *const st  = i == 0 ? NULL : &state;
        uint8_t *const          s   = i == 1 ? NULL : csig;
        const uint8_t *const    pks = i == 2 ? NULL : pk;

        at = (long) (10 + i);
        CHECK_MISUSE(BAD_ARGUMENT, hydro_sign_final_create(st, s, i == 2 ? NULL : &signer.sk));
        CHECK_MISUSE(BAD_ARGUMENT, hydro_sign_final_verify(st, s, siglen, pks));
        CHECK_MISUSE(BAD_ARGUMENT, hydro_sign_final_verify_keyring(st, s, siglen, pks, 1));
    }
    CHECK_MISUSE(BAD_ARGUMENT, hydro_sign_init(NULL, sign_ctx));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_sign_init(&state, NULL));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_sign_update(NULL, "m", 1));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_sign_update(&state, NULL, 1));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_sign_sk_to_keypair(NULL, &signer.sk));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_sign_sk_to_keypair(&sign_kp, NULL));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_sign_expand_pk(NULL, pk));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_sign_expand_pk(&exp_pk, NULL));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_sign_expand_sk(NULL, &signer.sk));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_sign_expand_sk(&exp_sk, NULL));

    for (i = 0; i < COUNT(bad_lengths); i++) {
        const size_t len = bad_lengths[i];

        at = (long) i;
        CHECK_REFUSED(hydro_sign_verify(short_csig, len, "m", 1, sign_ctx, pk));
        CHECK_REFUSED(hydro_sign_verify_keyring(short_csig, len, "m", 1, sign_ctx, pk, 1));
        CHECK_REFUSED(hydro_sign_verify_expanded(short_csig, len, "m", 1, sign_ctx, &exp_pk));
        CHECK_REFUSED(hydro_sign_final_verify(&state, short_csig, len, pk));
        CHECK_REFUSED(hydro_sign_final_verify_keyring(&state, short_csig, len, pk, 1));
    }
    for (i = 0; i < COUNT(bad_counts); i++) {
        const size_t count = bad_counts[i];

        at = (long) i;
        CHECK_MISUSE(BAD_ARGUMENT,
                     hydro_sign_verify_keyring(csig, siglen, "m", 1, sign_ctx, pk, count));
        CHECK_MISUSE(BAD_ARGUMENT,
                     hydro_sign_final_verify_keyring(&state, csig, siglen, pk, count));
    }
    unwatch();
    free(short_csig);

    memset(&state, 0, sizeof state);
    exp_pk.initialized = 0;
    exp_sk.initialized = 0;
    watch(csig, sizeof csig);
    watch(&state, sizeof state);
    CHECK_MISUSE(BAD_STATE, hydro_sign_update(&state, "m", 1));
    CHECK_MISUSE(BAD_STATE, hydro_sign_final_create(&state, csig, &signer.sk));
    CHECK_MISUSE(BAD_STATE, hydro_sign_final_verify(&state, csig, siglen, pk));
    CHECK_MISUSE(BAD_STATE, hydro_sign_final_verify_keyring(&state, csig, siglen, pk, 1));
    CHECK_MISUSE(BAD_STATE, hydro_sign_create_expanded(csig, "m", 1, sign_ctx, &exp_sk));
    CHECK_MISUSE(BAD_STATE, hydro_sign_verify_expanded(csig, siglen, "m", 1, sign_ctx, &exp_pk));
    unwatch();
}

/*
 * A wrong bit in y or in v always gives a signature that must not be used.
 *
 * In O and in L, the wrong bit is in the column that is multiplied by the first oil variable.
 * If that variable is zero, for about one signature in 16, the signature is the one that should have been made.
 */
static void
test_sign_faults(void)
{
    static const int faults[] = { HYDRO_INTERNAL_UOV_FAULT_O, HYDRO_INTERNAL_UOV_FAULT_Y,
                                  HYDRO_INTERNAL_UOV_FAULT_V, HYDRO_INTERNAL_UOV_FAULT_L };
    uint8_t          csig[HYDRO_SIGN_BYTES];
    const uint8_t   *oil = &csig[HYDRO_INTERNAL_UOV_SIG_W + HYDRO_INTERNAL_UOV_VBYTES];
    sign_form        how;
    size_t           mlen, i;

    CHECK_WORKS(hydro_sign_expand_sk(&exp_sk, &signer.sk));
    for (how = SIGN; how < SIGN_FORMS; how++) {
        for (i = 0; i < COUNT(faults); i++) {
            const bool is_o            = faults[i] == HYDRO_INTERNAL_UOV_FAULT_O;
            const bool can_be_harmless = is_o || faults[i] == HYDRO_INTERNAL_UOV_FAULT_L;
            int        detected        = 0;
            int        harmless        = 0;

            hydro_internal_test_uov_fault = faults[i];
            /* An expanded key already has O, so that's where the bit has to be. */
            exp_sk.o_p1_s[0] ^= is_o;
            for (mlen = 0; mlen < 1000; mlen++) {
                at = (long) (10000 * how + 1000 * i + mlen);
                memset(csig, FILLER, sizeof csig);
                if (sign_as(how, csig, message, mlen) == 0) {
                    harmless++;
                    CHECK_AT(can_be_harmless && (oil[0] & 0x0f) == 0, at);
                    CHECK_WORKS(verify_as(VERIFY, csig, message, mlen, sign_ctx, signer.pk));
                } else {
                    detected++;
                    CHECK_AT(is_filled(csig, 0, sizeof csig), at);
                }
                if (detected >= 16 && (harmless > 0 || !can_be_harmless)) {
                    break;
                }
            }
            CHECK_AT(mlen < 1000, at);
            exp_sk.o_p1_s[0] ^= is_o;
            hydro_internal_test_uov_fault = 0;
        }
    }
}

/* An expanded key that changed in memory gives a right signature, or nothing. */
static void
test_sign_corrupted_expanded_key(void)
{
    uint8_t csig[HYDRO_SIGN_BYTES];
    size_t  i;
    int     detected = 0;

    CHECK_WORKS(hydro_sign_expand_sk(&exp_sk, &signer.sk));
    for (i = 0; i < sizeof exp_sk.o_p1_s; i = next_position(i, sizeof exp_sk.o_p1_s, 7919)) {
        at = (long) i;
        flip(exp_sk.o_p1_s, i);
        memset(csig, FILLER, sizeof csig);
        if (sign_as(SIGN_EXPANDED, csig, message, 100) == 0) {
            CHECK_WORKS(verify_as(VERIFY, csig, message, 100, sign_ctx, signer.pk));
        } else {
            detected++;
            CHECK_AT(is_filled(csig, 0, sizeof csig), at);
        }
        flip(exp_sk.o_p1_s, i);
    }
    CHECK(detected > 0);
    memset(csig, FILLER, sizeof csig);
    watch(csig, sizeof csig);
    for (i = 0; i < sizeof exp_sk.sk_seed; i++) {
        at = -(long) i;
        flip(exp_sk.sk_seed, i);
        expect_zeros(csig, sizeof csig);
        CHECK_REJECTED(sign_as(SIGN_EXPANDED, csig, message, 100));
        flip(exp_sk.sk_seed, i);
    }

    /* Nothing can be solved with this one, so every attempt fails. */
    at = -100;
    memset(exp_sk.o_p1_s, 0, sizeof exp_sk.o_p1_s);
    expect_zeros(csig, sizeof csig);
    CHECK_REJECTED(sign_as(SIGN_EXPANDED, csig, message, 100));
    unwatch();
}

static void
test_aborts(void)
{
    const uint8_t    seed[HYDRO_SEEDBYTES] = { 0 };
    hydro_kx_keypair kp;

    CHECK_ABORTS(hydro_kx_keygen(NULL));
    CHECK_ABORTS(hydro_kx_keygen_deterministic(NULL, seed));
    CHECK_ABORTS(hydro_kx_keygen_deterministic(&kp, NULL));
    CHECK_ABORTS(hydro_kx_set_key_id(NULL, 1));
    CHECK_ABORTS(hydro_kx_state_wipe(NULL));
    CHECK_ABORTS(hydro_sign_keygen(NULL));
    CHECK_ABORTS(hydro_sign_keygen_deterministic(NULL, seed));
    CHECK_ABORTS(hydro_sign_keygen_deterministic(&sign_kp, NULL));
    CHECK_ABORTS(hydro_sign_set_key_id(NULL, 1));
}

typedef struct test_case {
    const char *name;
    void (*run)(void);
    void (*run_step)(kx_step s);
} test_case;

static const test_case tests[] = {
    { "kx_keys", .run = test_kx_keys },
    { "kx_pk_validate", .run = test_kx_pk_validate },
    { "kem", .run = test_kem },
    { "kem_failures", .run = test_kem_failures },
    { "kx_outputs", .run_step = test_kx_outputs },
    { "kx_misuse", .run_step = test_kx_misuse },
    { "kx_bad_keys", .run_step = test_kx_bad_keys },
    { "kx_dishonest_peer", .run_step = test_kx_dishonest_peer },
    { "kx_wrong_packets", .run_step = test_kx_wrong_packets },
    { "kx_disagreements", .run_step = test_kx_disagreements },
    { "kx_sessions", .run = test_kx_sessions },
    { "kx_server_keyring", .run_step = test_kx_server_keyring },
    { "kx_client_keyring", .run = test_kx_client_keyring },
    { "kx_anonymous_client", .run = test_kx_anonymous_client },
    { "sign_forms", .run = test_sign_forms },
    { "sign_forgeries", .run = test_sign_forgeries },
    { "sign_keys", .run = test_sign_keys },
    { "sign_other_suites", .run = test_sign_other_suites },
    { "sign_almost_valid", .run = test_sign_almost_valid },
    { "sign_keyring", .run = test_sign_keyring },
    { "sign_misuse", .run = test_sign_misuse },
    { "sign_faults", .run = test_sign_faults },
    { "sign_corrupted_expanded_key", .run = test_sign_corrupted_expanded_key },
    { "aborts", .run = test_aborts },
};

static void
run_test(const test_case *test)
{
    const kx_step last = test->run != NULL ? N_1 : KX_STEPS - 1;
    kx_step       s;
    int           before;

    for (s = N_1; s <= last; s++) {
        before = failures;
        at     = 0;
        restart_drbg(1);
        if (test->run != NULL) {
            test->run();
        } else {
            test->run_step(s);
        }
        CHECK(misuse_calls == 0);
        misuse_calls = 0;
        unwatch();
        if (failures > before) {
            printf("The failures above are in the test \"%s\"", test->name);
            printf(test->run != NULL ? "\n" : ", for %s\n", steps[s].name);
        }
    }
}

int
main(int argc, char *argv[])
{
    static const uint8_t seed[HYDRO_SEEDBYTES] = "What the tests use as messages";
    size_t               i;
    int                  j;

    hydro_random_buf_deterministic(message, sizeof message, seed);
    hydro_keygen_deterministic(psk, seed);
    hydro_keygen_deterministic(psk2, message);
    make_kx_keypair(&alice, 'a', 0xa11ce);
    make_kx_keypair(&bob, 'b', 0xb0b);
    make_kx_keypair(&mallory, 'm', 0xbad);
    make_sign_keypair(&signer, 's', 0x516e);
    make_sign_keypair(&other_signer, 'o', 0x07e6);
    restart_drbg(0); /* The tests use another seed, or they could make the same sessions again. */
    play(&first_run, psk);
    play(&second_run, psk);
    play(&run_without_psk, NULL);

    for (i = 0; i < COUNT(tests); i++) {
        for (j = 1; j < argc && strcmp(argv[j], tests[i].name) != 0; j++) {
        }
        if (argc == 1 || j < argc) {
            run_test(&tests[i]);
        }
    }
    return report("test_pq");
}

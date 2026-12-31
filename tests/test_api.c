/*
 * How the symmetric functions behave: errors, wiping, aliasing, replay windows, DRBG and encoding.
 * test_vectors.c checks the bytes they output.
 *
 * What is tested depends on the HYDRO_* macros, that have to be the same as for the library.
 *
 * The arguments are the names of the tests to run. By default, all of them do.
 */

#ifndef _DEFAULT_SOURCE
#    define _DEFAULT_SOURCE 1
#endif

#include <ctype.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "hydrogen.h"

#include "watch.h"

#if defined(HYDRO_CUSTOM_ABORT) && !defined(HYDRO_CUSTOM_RANDOM_LOCK) && !HYDRO_INTERNAL_STRICT_C99
#    error "An abort can leave the DRBG locked, so this also requires HYDRO_CUSTOM_RANDOM_LOCK"
#endif

#if defined(HYDRO_TEST_HOOKS) && (defined(HYDRO_CUSTOM_RANDOM) || defined(HYDRO_NO_PLATFORM_TRNG))
#    define REPRODUCIBLE_DRBG 1
#endif

#ifdef HYDRO_TEST_HOOKS
void       hydro_internal_test_rng_reset(void);
void       hydro_internal_test_rng_set_counter(uint64_t counter);
extern int hydro_internal_test_max_ways;
#endif

#define GUARDBYTES 17 /* Odd, so that nothing is aligned */
#define TAGBYTES   HYDRO_TAGBYTES
#define BOXBYTES   HYDRO_SECRETBOX_HEADERBYTES
#define OPSLIMIT   10

static const char ctx[] = "test_api";

static const size_t lengths[] = { 0, 1, 16, 127, 128, 129, 8191, 8192, 8193, 24577, 40000 };

static uint8_t key[HYDRO_KEYBYTES];
static uint8_t bad_key[HYDRO_KEYBYTES]; /* The same key, for another suite */
static uint8_t ring[5][HYDRO_KEYBYTES]; /* Three of these keys have the same identifier */

static unsigned int failures;
static char         context[100];

static volatile int sink;

static void
report(const char *file, int line, const char *what)
{
    static int last_line;
    static int repeated;

    failures++;
    repeated  = line == last_line ? repeated + 1 : 0;
    last_line = line;
    if (repeated < 5) {
        fprintf(stderr, "%s:%d: %s [%s]\n", file, line, what, context);
    }
}

static void
set_context(const char *format, ...)
{
    va_list ap;

    va_start(ap, format);
    vsnprintf(context, sizeof context, format, ap);
    va_end(ap);
}

static uint8_t *
new_buffer(size_t len)
{
    uint8_t *mem = allocate(len + 2 * GUARDBYTES);

    memset(mem, FILLER, len + 2 * GUARDBYTES);

    return &mem[GUARDBYTES];
}

static void
free_buffer(uint8_t *buf)
{
    free(buf - GUARDBYTES);
}

static bool
guards_ok(const uint8_t *buf, size_t len)
{
    return is_filled(buf - GUARDBYTES, FILLER, GUARDBYTES) &&
           is_filled(&buf[len], FILLER, GUARDBYTES);
}

static void
watch_buffer(uint8_t *buf, size_t len)
{
    watch(buf - GUARDBYTES, len + 2 * GUARDBYTES);
}

static void
watch_output(void *mem, size_t len)
{
    memset(mem, FILLER, len);
    watch(mem, len);
}

/* NO_MISUSE is what authentication and parse failures must report. */
enum {
    UNSPECIFIED = -1,
    NO_MISUSE   = 0,
#ifdef HYDRO_DEBUG_MISUSE
    BAD_ARGUMENT = HYDRO_MISUSE_BAD_ARGUMENT,
    BAD_LENGTH   = HYDRO_MISUSE_BAD_LENGTH,
    BAD_STATE    = HYDRO_MISUSE_BAD_STATE
#else
    BAD_ARGUMENT = 0,
    BAD_LENGTH   = 0,
    BAD_STATE    = 0
#endif
};

static bool         locked;
static unsigned int lock_count;

#ifdef HYDRO_CUSTOM_RANDOM_LOCK
void
hydro_random_custom_lock(void)
{
    if (locked) {
        report(__FILE__, __LINE__, "the DRBG was already locked");
    }
    locked = true;
    lock_count++;
}

void
hydro_random_custom_unlock(void)
{
    if (!locked) {
        report(__FILE__, __LINE__, "the DRBG was not locked");
    }
    locked = false;
}
#endif

#ifdef HYDRO_CUSTOM_MEMORY
void *
hydro_custom_memcpy(void *dst, const void *src, size_t n)
{
    const uintptr_t distance = (uintptr_t) dst - (uintptr_t) src;

    if (n == 0 || distance < n || 0 - distance < n) {
        report(__FILE__, __LINE__, "memcpy() hook called for nothing, or with an overlap");
    }
    return memcpy(dst, src, n);
}

void *
hydro_custom_memmove(void *dst, const void *src, size_t n)
{
    if (n == 0) {
        report(__FILE__, __LINE__, "memmove() hook called for nothing");
    }
    return memmove(dst, src, n);
}

void *
hydro_custom_memset(void *dst, int c, size_t n)
{
    if (n == 0) {
        report(__FILE__, __LINE__, "memset() hook called for nothing");
    }
    return memset(dst, c, n);
}
#endif

static void
check(bool ok, int misuse, const char *what, const char *file, int line)
{
    if (!ok) {
        report(file, line, what);
    }
    if (misuse != UNSPECIFIED &&
        (misuse_code != misuse || misuse_calls != (misuse != NO_MISUSE ? 1 : 0))) {
        report(file, line, "wrong call to hydro_debug_misuse()");
    }
    if (locked) {
        report(file, line, "the DRBG is still locked");
        locked = false;
    }
    misuse_calls = 0;
    misuse_code  = NO_MISUSE;
}

static void
check_with_memory(bool ok, int misuse, const char *what, const char *file, int line)
{
    check(ok, misuse, what, file, line);
    if (!restore_watched()) {
        report(file, line, "unexpected memory content after the call");
    }
}

#define CHECK(COND) check(COND, NO_MISUSE, #COND, __FILE__, __LINE__)

#define CHECK_RETURNS(RET, CALL) \
    check_with_memory((CALL) == (RET), NO_MISUSE, #CALL " == " #RET, __FILE__, __LINE__)

#define CHECK_WORKS(CALL) CHECK_RETURNS(0, CALL)
#define CHECK_FAILS(CALL) CHECK_RETURNS(-1, CALL)

#define CHECK_MISUSE(CODE, CALL)                                                   \
    do {                                                                           \
        lock_count = 0;                                                            \
        check_with_memory((CALL) == -1, CODE, #CALL " == -1", __FILE__, __LINE__); \
        CHECK(lock_count == 0);                                                    \
    } while (0)

/* For the size of received data, that isn't a misuse. */
#define CHECK_REFUSED(CALL) CHECK_MISUSE(NO_MISUSE, CALL)

/* Every draw takes the lock once, so this counts the draws. */
#ifdef HYDRO_CUSTOM_RANDOM_LOCK
#    define CHECK_DRAWS(COUNT, CALL)      \
        do {                              \
            lock_count = 0;               \
            CALL;                         \
            CHECK(lock_count == (COUNT)); \
        } while (0)
#else
#    define CHECK_DRAWS(COUNT, CALL) CALL
#endif

/* Aborts are caught with longjmp() if the library lets us do it, and in a child process if not. */
#ifdef HYDRO_CUSTOM_ABORT
static jmp_buf expected_abort;
static jmp_buf unexpected_abort;
static bool    is_abort_expected;

void
hydro_custom_abort(void)
{
    locked = false;
    if (is_abort_expected) {
        is_abort_expected = false;
        longjmp(expected_abort, 1);
    }
    longjmp(unexpected_abort, 1);
}

#    define CHECK_ABORTS(CODE, CALL)                                                 \
        do {                                                                         \
            if (setjmp(expected_abort) == 0) {                                       \
                is_abort_expected = true;                                            \
                CALL;                                                                \
                is_abort_expected = false;                                           \
                check_with_memory(false, CODE, #CALL " aborts", __FILE__, __LINE__); \
            } else {                                                                 \
                check_with_memory(true, CODE, #CALL, __FILE__, __LINE__);            \
            }                                                                        \
        } while (0)
#else
#    define CHILD_ABORTED 60 /* + the misuse code */

static bool is_abort_expected;

static void
on_abort(int sig)
{
    (void) sig;
    if (is_abort_expected) {
        _exit(CHILD_ABORTED + misuse_code);
    }
}

static void
check_aborted(pid_t child, int misuse, const char *what, const char *file, int line)
{
    int status = 0;

    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
        WEXITSTATUS(status) < CHILD_ABORTED) {
        report(file, line, what);
    } else if (misuse != UNSPECIFIED && WEXITSTATUS(status) != CHILD_ABORTED + misuse) {
        report(file, line, "wrong call to hydro_debug_misuse()");
    }
}

#    define CHECK_ABORTS(CODE, CALL)                                         \
        do {                                                                 \
            const pid_t child = fork();                                      \
                                                                             \
            if (child == 0) {                                                \
                is_abort_expected = true;                                    \
                CALL;                                                        \
                _exit(0);                                                    \
            }                                                                \
            check_aborted(child, CODE, #CALL " aborts", __FILE__, __LINE__); \
        } while (0)
#endif

#if defined(HYDRO_CUSTOM_RANDOM) || defined(HYDRO_NO_PLATFORM_TRNG)
static void
make_seed(uint8_t seed[HYDRO_SEEDBYTES], unsigned int n)
{
    int i;

    for (i = 0; i < HYDRO_SEEDBYTES; i++) {
        seed[i] = (uint8_t) (37 * n + (unsigned int) i + 1);
    }
}
#endif

#ifdef HYDRO_CUSTOM_RANDOM
static unsigned int entropy_calls;
static bool         entropy_fails;
static bool         entropy_is_zero;

int
hydro_random_custom_fill(uint8_t seed[HYDRO_SEEDBYTES])
{
    if (entropy_fails) {
        return 1;
    }
    make_seed(seed, entropy_calls++);
    if (entropy_is_zero) {
        memset(seed, 0, HYDRO_SEEDBYTES);
    }
    return 0;
}
#endif

static void
restart_drbg(void)
{
#ifdef HYDRO_NO_PLATFORM_TRNG
    uint8_t seed[HYDRO_SEEDBYTES];
#endif

#ifdef HYDRO_TEST_HOOKS
    hydro_internal_test_rng_reset();
#endif
#ifdef HYDRO_CUSTOM_RANDOM
    entropy_calls = 0;
#endif
#ifdef HYDRO_NO_PLATFORM_TRNG
    make_seed(seed, 0);
    hydro_random_inject_entropy(seed, sizeof seed);
#endif
}

/* SplitMix64, for the inputs. */
static uint64_t
prng(void)
{
    static uint64_t state;
    uint64_t        z;

    state += 0x9e3779b97f4a7c15ULL;
    z = state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;

    return z ^ (z >> 31);
}

static size_t
prng_below(size_t bound)
{
    return (size_t) (prng() % bound);
}

static void
fill(void *mem, size_t len)
{
    uint8_t *bytes = mem;
    size_t   i;

    for (i = 0; i < len; i++) {
        bytes[i] = (uint8_t) prng();
    }
}

static void
make_key(uint8_t out[HYDRO_KEYBYTES], uint8_t n, uint32_t key_id)
{
    uint8_t seed[HYDRO_SEEDBYTES];

    memset(seed, n, sizeof seed);
    hydro_keygen_deterministic(out, seed);
    hydro_header_set_key_id(out, key_id);
}

static void
start_session(hydro_session *session)
{
    CHECK(hydro_session_init_key(session, ctx, key) == 0);
}

static void
split_session(hydro_session_pair *pair, hydro_role role)
{
    hydro_session session;

    start_session(&session);
    CHECK(hydro_session_split(&session, pair, role) == 0);
}

static bool
same_session(const hydro_session *a, const hydro_session *b)
{
    return memcmp(a, b, sizeof *a) == 0;
}

static bool
is_at_offset(const hydro_session *session, bool is_keyed, uint64_t squeeze_offset)
{
    return session->initialized == 1 && session->is_keyed == (is_keyed ? 1 : 0) &&
           session->squeeze_offset == squeeze_offset && session->has_squeezer == 0 &&
           is_filled(session->squeezer, 0, sizeof session->squeezer) &&
           is_filled(session->reserved, 0, sizeof session->reserved);
}

static void
store64_le(uint8_t *out, uint64_t x)
{
    int i;

    for (i = 0; i < 8; i++) {
        out[i] = (uint8_t) (x >> (8 * i));
    }
}

static void
absorb_with_trailer(hydro_session *session, uint8_t trailer, const uint8_t *in, size_t len)
{
    session->st[16] ^= trailer ^ 0x14; /* hydro_session_absorb() adds 0x14 */
    hydro_session_absorb(session, in, len);
}

/* Starts a session from any block, even one that the library would refuse to use. */
static void
start_raw_session(hydro_session *session, const uint8_t secret[32], const uint8_t *block,
                  size_t block_len)
{
    memset(session, 0, sizeof *session);
    session->is_keyed    = 1;
    session->initialized = 1;
    absorb_with_trailer(session, 0x02, secret, 32);
    absorb_with_trailer(session, 0x0a, block, block_len);
    session->squeeze_offset = 0;
}

/* `prefix` gets what a box and the header of a session start with: the header of a key, and a nonce. */
static void
start_with_nonce(hydro_session *session, uint8_t prefix[HYDRO_HEADERBYTES + 24], uint8_t mode,
                 const char *mode_ctx, const uint8_t any_key[HYDRO_KEYBYTES])
{
    uint8_t block[HYDRO_HEADERBYTES + 1 + HYDRO_CONTEXTBYTES + 24];

    memcpy(prefix, any_key, HYDRO_HEADERBYTES);
    fill(&prefix[HYDRO_HEADERBYTES], 24);
    memcpy(block, any_key, HYDRO_HEADERBYTES);
    block[5] = mode;
    memcpy(&block[6], mode_ctx, HYDRO_CONTEXTBYTES);
    memcpy(&block[14], &prefix[HYDRO_HEADERBYTES], 24);
    start_raw_session(session, &any_key[HYDRO_HEADERBYTES], block, sizeof block);
}

/* hydro_secretbox_encrypt(), for keys of any suite. */
static void
seal_raw_box(uint8_t *c, const uint8_t *m, size_t mlen, uint64_t msg_id, const char *box_ctx,
             const uint8_t any_key[HYDRO_KEYBYTES])
{
    hydro_session session;

    start_with_nonce(&session, c, 0x09, box_ctx, any_key);
    CHECK(hydro_session_encrypt_at(&session, &c[BOXBYTES - TAGBYTES], mlen + TAGBYTES, m, mlen,
                                   msg_id, NULL, 0) == 0);
}

static void
test_keys(void)
{
    uint8_t new_key[HYDRO_KEYBYTES] = { 0 };
    uint8_t seed[HYDRO_SEEDBYTES]   = { 0 };

    /* Found by brute force: the identifier would be 0, which is replaced with 1. */
#if HYDRO_SUITE_ID == 0x01
    store64_le(seed, 2863004520U);
    hydro_keygen_deterministic(new_key, seed);
    CHECK(hydro_header_key_id(new_key) == 1);
#endif

    watch(new_key, sizeof new_key);
    memcpy(expected_memory(&new_key[1], 4), "\x04\x03\x02\x81", 4);
    CHECK_WORKS((hydro_header_set_key_id(new_key, 0x81020304), 0));
    unwatch();
    memcpy(new_key, "\x7f\x04\x03\x02\x81", HYDRO_HEADERBYTES);
    CHECK(hydro_header_suite_id(new_key) == 0x7f && hydro_header_key_id(new_key) == 0x81020304);

    watch(new_key, sizeof new_key);
    CHECK_ABORTS(BAD_ARGUMENT, hydro_keygen(NULL));
    CHECK_ABORTS(BAD_ARGUMENT, hydro_keygen_deterministic(NULL, seed));
    CHECK_ABORTS(BAD_ARGUMENT, hydro_keygen_deterministic(new_key, NULL));
    CHECK_ABORTS(BAD_ARGUMENT, sink = hydro_header_suite_id(NULL));
    CHECK_ABORTS(BAD_ARGUMENT, sink = (int) hydro_header_key_id(NULL));
    CHECK_ABORTS(BAD_ARGUMENT, hydro_header_set_key_id(NULL, 1));
}

static void
test_session_init(void)
{
    hydro_session session;

    memset(&session, FILLER, sizeof session);
    hydro_session_init_deterministic(&session, ctx);
    CHECK(is_at_offset(&session, false, 0));
    memset(&session, FILLER, sizeof session);
    CHECK(hydro_session_init_key(&session, ctx, key) == 0 && is_at_offset(&session, true, 0));
    memset(&session, FILLER, sizeof session);
    CHECK(hydro_session_init_with_nonce(&session, ctx, key, NULL, 0) == 0);
    CHECK(is_at_offset(&session, true, 0));

    watch_output(&session, sizeof session);
    CHECK_ABORTS(BAD_ARGUMENT, hydro_session_init_deterministic(NULL, ctx));
    CHECK_ABORTS(BAD_ARGUMENT, hydro_session_init_deterministic(&session, NULL));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_init_key(NULL, ctx, key));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_init_key(&session, NULL, key));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_init_key(&session, ctx, NULL));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_init_with_nonce(NULL, ctx, key, "nonce", 5));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_init_with_nonce(&session, NULL, key, "nonce", 5));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_init_with_nonce(&session, ctx, NULL, "nonce", 5));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_init_with_nonce(&session, ctx, key, NULL, 5));
    expect_zeros(&session, sizeof session);
    CHECK_FAILS(hydro_session_init_key(&session, ctx, bad_key));
    expect_zeros(&session, sizeof session);
    CHECK_FAILS(hydro_session_init_with_nonce(&session, ctx, bad_key, "nonce", 5));
}

static void
test_session_open(void)
{
    hydro_session a, b;
    uint8_t       header[HYDRO_SESSION_HEADERBYTES + 1];
    const size_t  len = HYDRO_SESSION_HEADERBYTES;
    size_t        i;

    memset(&a, FILLER, sizeof a);
    CHECK(hydro_session_init(&a, header, ctx, ring[3]) == 0 && is_at_offset(&a, true, TAGBYTES));
    memset(&b, FILLER, sizeof b);
    CHECK(hydro_session_open(&b, header, len, ctx, ring[3]) == 0 && same_session(&a, &b));
    memset(&b, FILLER, sizeof b);
    CHECK(hydro_session_open_keyring(&b, header, len, ctx, ring[0], 4) == 0);
    CHECK(same_session(&a, &b));

    watch_output(&b, sizeof b);
    expect_zeros(&b, sizeof b);
    CHECK_FAILS(hydro_session_open_keyring(&b, header, len, ctx, ring[0], 3));
    for (i = 0; i < len; i++) {
        set_context("byte %zu of the header", i);
        header[i] ^= (uint8_t) (1 << (i % 8));
        expect_zeros(&b, sizeof b);
        CHECK_FAILS(hydro_session_open(&b, header, len, ctx, ring[3]));
        header[i] ^= (uint8_t) (1 << (i % 8));
    }

    set_context("another suite");
    start_with_nonce(&a, header, 0x03, ctx, bad_key);
    CHECK(hydro_session_encrypt_detached(&a, NULL, 0, &header[len - TAGBYTES], NULL, 0) == 0);
    expect_zeros(&b, sizeof b);
    CHECK_FAILS(hydro_session_open(&b, header, len, ctx, bad_key));
    start_with_nonce(&a, header, 0x03, ctx, key);
    CHECK(hydro_session_encrypt_detached(&a, NULL, 0, &header[len - TAGBYTES], NULL, 0) == 0);
    CHECK_WORKS(hydro_session_open(&a, header, len, ctx, key));

    set_context("arguments");
    watch_output(header, sizeof header);
    expect_zeros(&b, sizeof b);
    expect_zeros(header, len);
    CHECK_FAILS(hydro_session_init(&b, header, ctx, bad_key));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_init(NULL, header, ctx, key));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_init(&b, NULL, ctx, key));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_init(&b, header, NULL, key));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_init(&b, header, ctx, NULL));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_open_keyring(NULL, header, 1, ctx, key, 1));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_open_keyring(&b, NULL, len, ctx, key, 1));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_open_keyring(&b, header, 1, NULL, key, 1));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_open_keyring(&b, header, 1, ctx, NULL, 1));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_open_keyring(&b, header, 1, ctx, key, 0));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_open_keyring(&b, header, 1, ctx, key,
                                                          SIZE_MAX / HYDRO_KEYBYTES + 1));
    for (i = len - 1; i <= len + 1; i += 2) {
        CHECK_REFUSED(hydro_session_open(&b, header, i, ctx, key));
        CHECK_REFUSED(hydro_session_open_keyring(&b, header, i, ctx, key, 1));
    }
}

typedef enum placement { DISJOINT, IN_PLACE, DETACHED } placement;

typedef enum kind { ORDERED, FINAL, INDEXED, KINDS } kind;

static int
seal(hydro_session *session, placement where, kind order, uint8_t *c, size_t c_maxlen,
     const uint8_t *m, size_t mlen, uint64_t msg_id, const uint8_t *ad, size_t adlen)
{
    uint8_t *const buf = mlen > 0 ? c : NULL;

    if (where != DISJOINT) {
        memcpy(c, m, mlen);
        m = c;
    }
    if (order == FINAL) {
        return hydro_session_encrypt_final(session, c, c_maxlen, m, mlen, ad, adlen);
    }
    if (where == DETACHED) {
        return order == INDEXED
                   ? hydro_session_encrypt_detached_at(session, buf, mlen, &c[mlen], msg_id, ad,
                                                       adlen)
                   : hydro_session_encrypt_detached(session, buf, mlen, &c[mlen], ad, adlen);
    }
    return order == INDEXED
               ? hydro_session_encrypt_at(session, c, c_maxlen, m, mlen, msg_id, ad, adlen)
               : hydro_session_encrypt(session, c, c_maxlen, m, mlen, ad, adlen);
}

/* Every way to receive one, in the same order as the kinds of messages. */
typedef enum method {
    DECRYPT,
    DECRYPT_DETACHED,
    ADMIT,
    DECRYPT_FINAL,
    DECRYPT_AT,
    DECRYPT_DETACHED_AT,
    DECRYPT_AT_WINDOW,
    ADMIT_AT,
    METHODS
} method;

static bool
is_detached(method how)
{
    return how == DECRYPT_DETACHED || how == DECRYPT_DETACHED_AT;
}

typedef struct receiver {
    hydro_session         session;
    hydro_session_pending pending;
    hydro_session_pair    pair;
    size_t                peer_index;
    hydro_replay_window   window;
    uint64_t              bitmap[3];
} receiver;

static void
receiver_init(receiver *r, hydro_session *sender, hydro_role role)
{
    hydro_session      session;
    hydro_session_pair pair;

    memset(r, FILLER, sizeof *r);
    split_session(&pair, role);
    r->session = pair.rx;
    *sender    = pair.rx;
    start_session(&session);
    CHECK(hydro_session_split_pending(&session, &r->pending, role) == 0);
    CHECK(hydro_replay_init(&r->window, r->bitmap, COUNT(r->bitmap)) == 0);
}

/* The detached functions decrypt `m`, and only use the tag of `c`. */
static int
receive(receiver *r, method how, void *m, size_t m_maxlen, const uint8_t *c, size_t clen,
        uint64_t msg_id, const void *ad, size_t adlen)
{
    const size_t mlen = clen - TAGBYTES;

    switch (how) {
    case DECRYPT:
        return hydro_session_decrypt(&r->session, m, m_maxlen, c, clen, ad, adlen);
    case DECRYPT_DETACHED:
        return hydro_session_decrypt_detached(&r->session, m, mlen, &c[mlen], ad, adlen);
    case DECRYPT_FINAL:
        return hydro_session_decrypt_final(&r->session, m, m_maxlen, c, clen, ad, adlen);
    case DECRYPT_AT:
        return hydro_session_decrypt_at(&r->session, m, m_maxlen, c, clen, msg_id, ad, adlen);
    case DECRYPT_DETACHED_AT:
        return hydro_session_decrypt_detached_at(&r->session, m, mlen, &c[mlen], msg_id, ad, adlen);
    case DECRYPT_AT_WINDOW:
        return hydro_session_decrypt_at_window(&r->session, &r->window, m, m_maxlen, c, clen,
                                               msg_id, ad, adlen);
    case ADMIT:
        return hydro_session_admit(&r->pending, &r->pair, &r->peer_index, m, m_maxlen, c, clen, ad,
                                   adlen);
    default:
        return hydro_session_admit_at(&r->pending, &r->pair, &r->peer_index, &r->window, m,
                                      m_maxlen, c, clen, msg_id, ad, adlen);
    }
}

/* `m` is what the message decrypts to, or NULL if it must be rejected. */
static void
check_receive(receiver *r, method how, bool in_place, const uint8_t *m, const uint8_t *c,
              size_t clen, uint64_t msg_id, const uint8_t *ad, size_t adlen)
{
    const size_t   mlen = clen - TAGBYTES;
    const int      ret  = m != NULL ? 0 : -1;
    uint8_t       *buf  = new_buffer(clen);
    const uint8_t *in   = in_place ? buf : c;
    uint8_t       *out  = in_place || mlen > 0 ? buf : NULL;

    if (in_place || is_detached(how)) {
        memcpy(buf, c, clen);
    }
    watch_buffer(buf, clen);
    expect_zeros(buf, mlen);
    if (m != NULL) {
        memcpy(expected_memory(buf, mlen), m, mlen);
    } else {
        watch(r, sizeof *r);
        if (how == ADMIT || how == ADMIT_AT) {
            memset(expected_memory(&r->peer_index, sizeof r->peer_index), 0xff,
                   sizeof r->peer_index);
        }
    }
    CHECK_RETURNS(ret, receive(r, how, out, in_place ? clen : mlen, in, clen, msg_id, ad, adlen));
    unwatch();
    free_buffer(buf);
}

static void
check_message(size_t mlen, size_t adlen, kind order)
{
    static const uint8_t ad_bytes[] = "some associated data";
    const uint8_t       *ad         = adlen > 0 ? ad_bytes : NULL;
    const uint64_t       msg_id     = 0x123456789abcdefULL;
    const size_t         clen       = mlen + TAGBYTES;
    uint8_t             *m          = new_buffer(mlen);
    uint8_t             *c          = new_buffer(clen);
    uint8_t             *c2         = new_buffer(clen);
    uint8_t              out[129];
    receiver             r;
    hydro_session        start, after, session;
    placement            where;
    method               how;
    kind                 accepted;
    size_t               i;
    int                  in_place;

    set_context("mlen=%zu adlen=%zu kind=%d", mlen, adlen, order);
    fill(m, mlen);
    receiver_init(&r, &start, HYDRO_ROLE_RESPONDER);
    CHECK(hydro_session_squeeze(&start, out, sizeof out) == 0); /* So that `squeezer` isn't empty */
    after = start;
    CHECK(seal(&after, DISJOINT, order, c, clen, mlen > 0 ? m : NULL, mlen, msg_id, ad, adlen) ==
          0);
    CHECK(guards_ok(c, clen) && guards_ok(m, mlen));
    CHECK(order == INDEXED ? same_session(&after, &start) : is_at_offset(&after, true, TAGBYTES));
    for (where = IN_PLACE; where <= (order == FINAL ? IN_PLACE : DETACHED); where++) {
        session = start;
        CHECK(seal(&session, where, order, c2, clen, m, mlen, msg_id, ad, adlen) == 0);
        CHECK(memcmp(c2, c, clen) == 0 && guards_ok(c2, clen) && same_session(&session, &after));
    }
    session = start;
    watch(&session, sizeof session);
    watch_buffer(c2, clen);
    CHECK_MISUSE(BAD_LENGTH,
                 seal(&session, DISJOINT, order, c2, clen - 1, m, mlen, msg_id, ad, adlen));
    unwatch();

    for (how = DECRYPT; how < METHODS; how++) {
        accepted = how < DECRYPT_FINAL ? ORDERED : how == DECRYPT_FINAL ? FINAL : INDEXED;
        for (in_place = 0; in_place < 2; in_place++) {
            set_context("mlen=%zu adlen=%zu kind=%d method=%d in_place=%d", mlen, adlen, order, how,
                        in_place);
            receiver_init(&r, &session, HYDRO_ROLE_RESPONDER);
            r.session    = start;
            r.pending.rx = start;
            if (order != accepted) {
                check_receive(&r, how, in_place, NULL, c, clen, msg_id, ad, adlen);
                continue;
            }
            if (mlen > 0 && !is_detached(how)) {
                watch(&r, sizeof r);
                watch_buffer(c2, clen);
                CHECK_REFUSED(receive(&r, how, c2, mlen - 1, in_place ? c2 : c, clen, msg_id, ad,
                                      adlen));
                unwatch();
            }
            /* The first and the last byte of the message, and the whole tag. */
            for (i = 0; i < clen; i = i == 0 && mlen > 1 ? mlen - 1 : i + 1) {
                c[i] ^= (uint8_t) (1 << (i % 8));
                check_receive(&r, how, in_place, NULL, c, clen, msg_id, ad, adlen);
                c[i] ^= (uint8_t) (1 << (i % 8));
            }
            check_receive(&r, how, in_place, m, c, clen, msg_id, ad, adlen);
            CHECK(same_session(how == ADMIT || how == ADMIT_AT ? &r.pair.rx : &r.session, &after));
        }
    }
    free_buffer(m);
    free_buffer(c);
    free_buffer(c2);
}

static void
test_messages(void)
{
    size_t i;
    kind   order;

    for (i = 0; i < COUNT(lengths); i++) {
        for (order = ORDERED; order < KINDS; order++) {
            check_message(lengths[i], 0, order);
            check_message(lengths[i], 20, order);
        }
    }
}

static void
check_unusable_session(bool is_initialized)
{
    hydro_session         session;
    hydro_session_pair    pair;
    hydro_session_pending pending;
    receiver              r;
    uint8_t               c[TAGBYTES + 4], m[TAGBYTES + 4];
    method                how;

    receiver_init(&r, &session, HYDRO_ROLE_RESPONDER);
    session.initialized = is_initialized;
    session.is_keyed    = !is_initialized;
    r.session           = session;
    r.pending.rx        = session;
    r.window.has_floor  = 1; /* A state is checked before a replay */
    r.window.floor_id   = 1;
    watch(&session, sizeof session);
    watch(&r, sizeof r);
    watch_output(&pair, sizeof pair);
    watch_output(&pending, sizeof pending);
    watch_output(c, sizeof c);
    watch_output(m, sizeof m);

    set_context("initialized=%d", is_initialized);
    CHECK_MISUSE(BAD_STATE, hydro_session_encrypt(&session, c, sizeof c, m, 4, NULL, 0));
    CHECK_MISUSE(BAD_STATE, hydro_session_encrypt_detached(&session, m, 4, c, NULL, 0));
    CHECK_MISUSE(BAD_STATE, hydro_session_encrypt_final(&session, c, sizeof c, m, 4, NULL, 0));
    CHECK_MISUSE(BAD_STATE, hydro_session_encrypt_at(&session, c, sizeof c, m, 4, 1, NULL, 0));
    CHECK_MISUSE(BAD_STATE, hydro_session_encrypt_detached_at(&session, m, 4, c, 1, NULL, 0));
    CHECK_MISUSE(BAD_STATE, hydro_session_split(&session, &pair, HYDRO_ROLE_INITIATOR));
    CHECK_MISUSE(BAD_STATE, hydro_session_split_pending(&session, &pending, HYDRO_ROLE_INITIATOR));
    for (how = DECRYPT; how < METHODS; how++) {
        set_context("initialized=%d method=%d", is_initialized, how);
        CHECK_MISUSE(BAD_STATE, receive(&r, how, m, sizeof m, c, sizeof c, 1, NULL, 0));
    }
    unwatch();
}

/*
 * Pointers, roles and counts are checked first, then lengths, then states.
 * To test that order, what comes after is wrong as well: no session is initialized here.
 */
static void
test_message_misuse(void)
{
    receiver      r;
    hydro_session s;
    const size_t  clen  = TAGBYTES + 4;
    const uint8_t ad[4] = { 0 };
    uint8_t       c[TAGBYTES + 4], m[TAGBYTES + 4];
    kind          order;
    method        how;
    size_t        i;

    receiver_init(&r, &s, HYDRO_ROLE_RESPONDER);
    s.initialized            = 0;
    r.session.initialized    = 0;
    r.pending.rx.initialized = 0;
    watch(&s, sizeof s);
    watch(&r, sizeof r);
    watch_output(c, sizeof c);
    watch_output(m, sizeof m);

    for (order = ORDERED; order < KINDS; order++) {
        set_context("kind=%d", order);
        CHECK_MISUSE(BAD_ARGUMENT, seal(NULL, DISJOINT, order, c, SIZE_MAX, m, SIZE_MAX, 1, ad, 4));
        CHECK_MISUSE(BAD_ARGUMENT,
                     seal(&s, DISJOINT, order, NULL, SIZE_MAX, m, SIZE_MAX, 1, ad, 4));
        CHECK_MISUSE(BAD_ARGUMENT,
                     seal(&s, DISJOINT, order, c, SIZE_MAX, NULL, SIZE_MAX, 1, ad, 4));
        CHECK_MISUSE(BAD_ARGUMENT, seal(&s, DISJOINT, order, c, SIZE_MAX, m, SIZE_MAX, 1, NULL, 4));
        CHECK_MISUSE(BAD_LENGTH,
                     seal(&s, DISJOINT, order, c, SIZE_MAX, m, SIZE_MAX - TAGBYTES + 1, 1, ad, 4));
    }
    set_context("detached");
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_encrypt_detached(NULL, m, 4, c, ad, 4));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_encrypt_detached(&s, m, 4, NULL, ad, 4));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_encrypt_detached_at(NULL, m, 4, c, 1, ad, 4));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_encrypt_detached_at(&s, m, 4, NULL, 1, ad, 4));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_decrypt_detached(NULL, m, 4, c, ad, 4));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_decrypt_detached(&s, m, 4, NULL, ad, 4));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_decrypt_detached_at(NULL, m, 4, c, 1, ad, 4));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_decrypt_detached_at(&s, m, 4, NULL, 1, ad, 4));

    set_context("states");
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_decrypt(NULL, m, sizeof m, c, clen, ad, 4));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_decrypt_final(NULL, m, sizeof m, c, clen, ad, 4));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_decrypt_at(NULL, m, sizeof m, c, clen, 1, ad, 4));
    CHECK_MISUSE(BAD_ARGUMENT,
                 hydro_session_decrypt_at_window(NULL, &r.window, m, sizeof m, c, clen, 1, ad, 4));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_decrypt_at_window(&s, NULL, m, sizeof m, c, clen, 1,
                                                               ad, 4));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_admit(NULL, &r.pair, NULL, m, sizeof m, c, clen, ad,
                                                   4));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_admit(&r.pending, NULL, NULL, m, sizeof m, c, clen, ad,
                                                   4));
    CHECK_MISUSE(BAD_ARGUMENT,
                 hydro_session_admit_at(NULL, &r.pair, NULL, &r.window, m, sizeof m, c, clen, 1, ad,
                                        4));
    CHECK_MISUSE(BAD_ARGUMENT,
                 hydro_session_admit_at(&r.pending, NULL, NULL, &r.window, m, sizeof m, c, clen, 1,
                                        ad, 4));
    CHECK_MISUSE(BAD_ARGUMENT,
                 hydro_session_admit_at(&r.pending, &r.pair, NULL, NULL, m, sizeof m, c, clen, 1,
                                        ad, 4));

    for (how = DECRYPT; how < METHODS; how++) {
        set_context("method=%d", how);
        if (is_detached(how)) {
            CHECK_MISUSE(BAD_ARGUMENT, receive(&r, how, NULL, 0, c, TAGBYTES + 1, 1, ad, 4));
            CHECK_MISUSE(BAD_ARGUMENT, receive(&r, how, m, sizeof m, c, clen, 1, NULL, 4));
            continue;
        }
        CHECK_REFUSED(receive(&r, how, NULL, 0, c, TAGBYTES + 1, 1, ad, 4));
        CHECK_MISUSE(BAD_ARGUMENT, receive(&r, how, NULL, 1, c, TAGBYTES, 1, ad, 4));
        CHECK_MISUSE(BAD_ARGUMENT, receive(&r, how, m, sizeof m, c, 5, 1, NULL, 4));
        CHECK_MISUSE(BAD_ARGUMENT, receive(&r, how, m, sizeof m, NULL, clen, 1, ad, 4));
        for (i = 0; i < TAGBYTES; i++) {
            CHECK_REFUSED(receive(&r, how, c, SIZE_MAX, c, i, 1, ad, 4));
            CHECK_MISUSE(BAD_ARGUMENT, receive(&r, how, NULL, SIZE_MAX, c, i, 1, ad, 4));
        }
    }
    unwatch();
    check_unusable_session(false);
    check_unusable_session(true);
}

static void
test_session_states(void)
{
    hydro_session         session = { 0 };
    hydro_session         clone;
    hydro_session_pair    pair;
    hydro_session_pending pending;
    uint8_t               out[40];

    watch(&session, sizeof session);
    watch_output(&clone, sizeof clone);
    watch_output(out, sizeof out);
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_squeeze(NULL, out, sizeof out));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_squeeze(&session, NULL, 1));
    CHECK_MISUSE(BAD_STATE, hydro_session_squeeze(&session, out, sizeof out));
    CHECK_ABORTS(BAD_ARGUMENT, hydro_session_absorb(NULL, "data", 4));
    CHECK_ABORTS(BAD_ARGUMENT, hydro_session_absorb(&session, NULL, 4));
    CHECK_ABORTS(BAD_STATE, hydro_session_absorb(&session, "data", 4));
    CHECK_ABORTS(BAD_ARGUMENT, hydro_session_ratchet(NULL));
    CHECK_ABORTS(BAD_STATE, hydro_session_ratchet(&session));
    CHECK_ABORTS(BAD_ARGUMENT, hydro_session_clone(NULL, &session));
    CHECK_ABORTS(BAD_ARGUMENT, hydro_session_clone(&clone, NULL));
    CHECK_ABORTS(BAD_STATE, hydro_session_clone(&clone, &session));
    CHECK_ABORTS(BAD_ARGUMENT, hydro_session_wipe(NULL));
    CHECK_ABORTS(BAD_ARGUMENT, hydro_session_pair_wipe(NULL));
    CHECK_ABORTS(BAD_ARGUMENT, hydro_session_pending_wipe(NULL));
    unwatch();

    memset(&session, FILLER, sizeof session);
    memset(&pair, FILLER, sizeof pair);
    memset(&pending, FILLER, sizeof pending);
    hydro_session_wipe(&session);
    hydro_session_pair_wipe(&pair);
    hydro_session_pending_wipe(&pending);
    CHECK(is_filled(&session, 0, sizeof session));
    CHECK(is_filled(&pair, 0, sizeof pair));
    CHECK(is_filled(&pending, 0, sizeof pending));
}

static void
check_squeeze(const hydro_session *start)
{
    const size_t  total    = 5000;
    uint8_t      *expected = new_buffer(total);
    uint8_t      *out      = new_buffer(total);
    hydro_session session  = *start;
    size_t        max_step, pos, n;
    uint64_t      offset;

    CHECK(hydro_session_squeeze(&session, expected, total) == 0 && guards_ok(expected, total));
    for (max_step = 1; max_step <= 2500; max_step += 7) {
        session = *start;
        memset(out, FILLER, total);
        for (pos = 0; pos < total; pos += n) {
            n = prng_below(max_step + 1);
            n = n < total - pos ? n : total - pos;
            CHECK(hydro_session_squeeze(&session, &out[pos], n) == 0);

            offset = start->squeeze_offset + pos + n;
            set_context("offset=%d max_step=%zu", (int) offset, max_step);
            CHECK(session.squeeze_offset == offset);
            CHECK(session.has_squeezer == (offset > 128 && offset % 128 != 0 ? 1 : 0));
            CHECK(session.has_squeezer || is_filled(session.squeezer, 0, sizeof session.squeezer));
            CHECK(memcmp(session.st, start->st, sizeof session.st) == 0);
        }
        CHECK(memcmp(out, expected, total) == 0 && guards_ok(out, total));
    }
    free_buffer(expected);
    free_buffer(out);
}

static void
test_squeeze(void)
{
    hydro_session session, clone;
    uint8_t       out[200];

    start_session(&session);
    check_squeeze(&session);
    CHECK(hydro_session_squeeze(&session, out, sizeof out) == 0);
    hydro_session_absorb(&session, NULL, 0);
    CHECK(is_at_offset(&session, true, TAGBYTES));
    check_squeeze(&session);

    CHECK(hydro_session_squeeze(&session, NULL, 0) == 0);
    CHECK(hydro_session_squeeze(&session, out, sizeof out) == 0);
    memset(&clone, FILLER, sizeof clone);
    hydro_session_clone(&clone, &session);
    CHECK(same_session(&clone, &session));
    hydro_session_clone(&clone, &clone);
    CHECK(same_session(&clone, &session));
    hydro_session_ratchet(&session);
    CHECK(is_at_offset(&session, true, 0));
    hydro_session_init_deterministic(&session, ctx);
    hydro_session_ratchet(&session);
    CHECK(is_at_offset(&session, false, 0));

    set_context("the last bytes that can be squeezed");
    session.squeeze_offset = UINT64_MAX - 100;
    watch(&session, sizeof session);
    watch(out, sizeof out);
    CHECK_MISUSE(BAD_LENGTH, hydro_session_squeeze(&session, out, 101));
    unwatch();
    CHECK(hydro_session_squeeze(&session, out, 100) == 0);
    CHECK(session.squeeze_offset == UINT64_MAX);
    CHECK_MISUSE(BAD_LENGTH, hydro_session_squeeze(&session, out, 1));
}

static void
test_split(void)
{
    static const hydro_role roles[] = { HYDRO_ROLE_INITIATOR, HYDRO_ROLE_RESPONDER };
    hydro_session           session, after[2];
    hydro_session_pair      pairs[2], aliased;
    hydro_session_pending   pending;
    uint8_t                 out[129];
    size_t                  i;

    for (i = 0; i < COUNT(roles); i++) {
        set_context("role=%zu", i);
        memset(&pairs[i], FILLER, sizeof pairs[i]);
        start_session(&after[i]);
        CHECK(hydro_session_squeeze(&after[i], out, sizeof out) == 0);
        CHECK(hydro_session_split(&after[i], &pairs[i], roles[i]) == 0);
        CHECK(is_at_offset(&after[i], true, 0));
        CHECK(is_at_offset(&pairs[i].tx, true, 0) && is_at_offset(&pairs[i].rx, true, 0));

        memset(&pending, FILLER, sizeof pending);
        start_session(&session);
        CHECK(hydro_session_split_pending(&session, &pending, roles[i]) == 0);
        CHECK(same_session(&session, &after[i]));
        CHECK(pending.peer_found == 1 && pending.peer_index == SIZE_MAX);
        CHECK(is_filled(pending.reserved, 0, sizeof pending.reserved));
        CHECK(same_session(&pending.rx, &pairs[i].rx));
        CHECK(memcmp(pending.binding, pairs[i].binding, sizeof pending.binding) == 0);
    }
    CHECK(same_session(&pairs[0].tx, &pairs[1].rx) && same_session(&pairs[0].rx, &pairs[1].tx));
    CHECK(memcmp(pairs[0].binding, pairs[1].binding, sizeof pairs[0].binding) == 0);
    CHECK(same_session(&after[0], &after[1]));

    set_context("session inside its pair");
    start_session(&aliased.tx);
    CHECK(hydro_session_split(&aliased.tx, &aliased, HYDRO_ROLE_INITIATOR) == 0);
    CHECK(memcmp(&aliased, &pairs[0], sizeof aliased) == 0);
    start_session(&aliased.rx);
    CHECK(hydro_session_split(&aliased.rx, &aliased, HYDRO_ROLE_INITIATOR) == 0);
    CHECK(memcmp(&aliased, &pairs[0], sizeof aliased) == 0);

    set_context("arguments");
    watch(&session, sizeof session);
    watch(&aliased, sizeof aliased);
    watch(&pending, sizeof pending);
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_split(NULL, &aliased, HYDRO_ROLE_INITIATOR));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_split(&session, NULL, HYDRO_ROLE_INITIATOR));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_split(&session, &aliased, (hydro_role) 2));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_split_pending(NULL, &pending, HYDRO_ROLE_INITIATOR));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_split_pending(&session, NULL, HYDRO_ROLE_INITIATOR));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_session_split_pending(&session, &pending, (hydro_role) 2));
}

/* An admitted pair is the one that a split gives, once the first message has been received. */
static void
check_admission(hydro_role role, bool is_indexed)
{
    const method       how   = is_indexed ? ADMIT_AT : ADMIT;
    const uint8_t     *hello = (const uint8_t *) "hello";
    receiver           r;
    hydro_session      sender;
    hydro_session_pair expected;
    uint8_t            c[TAGBYTES + 5], m[TAGBYTES + 5];

    set_context("role=%d indexed=%d", role, is_indexed);
    receiver_init(&r, &sender, role);
    split_session(&expected, role);
    CHECK(seal(&sender, DISJOINT, is_indexed ? INDEXED : ORDERED, c, sizeof c, hello, 5, 7,
               NULL, 0) == 0);
    expected.rx = sender;

    r.pending.peer_index = 3;
    r.pending.peer_found = 0;
    check_receive(&r, how, false, NULL, c, sizeof c, 7, NULL, 0);
    r.pending.peer_found = 1;
    check_receive(&r, how, true, hello, c, sizeof c, 7, NULL, 0);
    CHECK(memcmp(&r.pair, &expected, sizeof expected) == 0 && r.peer_index == 3);
    CHECK(is_filled(&r.pending, 0, sizeof r.pending));
    if (is_indexed) {
        CHECK(r.window.has_max == 1 && r.window.max_msg_id == 7);
        CHECK(r.bitmap[0] == (uint64_t) 1 << 7 && r.bitmap[1] == 0 && r.bitmap[2] == 0);
    }

    receiver_init(&r, &sender, role);
    if (is_indexed) {
        CHECK(hydro_session_admit_at(&r.pending, &r.pair, NULL, &r.window, m, sizeof m, c, sizeof c,
                                     8, NULL, 0) == -1);
        CHECK(hydro_session_admit_at(&r.pending, &r.pair, NULL, &r.window, m, sizeof m, c, sizeof c,
                                     7, NULL, 0) == 0);
    } else {
        CHECK(hydro_session_admit(&r.pending, &r.pair, NULL, m, sizeof m, c, sizeof c - 1, NULL,
                                  0) == -1);
        CHECK(hydro_session_admit(&r.pending, &r.pair, NULL, m, sizeof m, c, sizeof c, NULL,
                                  0) == 0);
    }
}

static void
test_admission(void)
{
    check_admission(HYDRO_ROLE_INITIATOR, false);
    check_admission(HYDRO_ROLE_INITIATOR, true);
    check_admission(HYDRO_ROLE_RESPONDER, false);
    check_admission(HYDRO_ROLE_RESPONDER, true);
}

static void
test_windows(void)
{
    receiver      r;
    hydro_session sender;
    uint8_t       c[TAGBYTES + 5], m[TAGBYTES + 5];
    int           i;

    receiver_init(&r, &sender, HYDRO_ROLE_RESPONDER);
    CHECK(hydro_session_encrypt_at(&sender, c, sizeof c, "hello", 5, 7, NULL, 0) == 0);

    for (i = 0; i < 2; i++) {
        set_context("window without %s", i == 0 ? "enough words" : "a bitmap");
        r.window.word_count = i == 0 ? 1 : COUNT(r.bitmap);
        r.window.bitmap     = i == 0 ? r.bitmap : NULL;
        watch(&r, sizeof r);
        watch_output(m, sizeof m);
        CHECK_MISUSE(BAD_STATE, hydro_replay_accept(&r.window, 7));
        CHECK_MISUSE(BAD_STATE,
                     receive(&r, DECRYPT_AT_WINDOW, m, sizeof m, c, sizeof c, 7, NULL, 0));
        CHECK_MISUSE(BAD_STATE, receive(&r, ADMIT_AT, m, sizeof m, c, sizeof c, 7, NULL, 0));
        unwatch();
    }

    set_context("floor");
    CHECK(hydro_replay_init_floor(&r.window, r.bitmap, COUNT(r.bitmap), 7) == 0);
    for (i = 0; i < 2; i++) {
        check_receive(&r, DECRYPT_AT_WINDOW, i, NULL, c, sizeof c, 7, NULL, 0);
        check_receive(&r, ADMIT_AT, i, NULL, c, sizeof c, 7, NULL, 0);
    }

    set_context("replay");
    CHECK(hydro_replay_init(&r.window, r.bitmap, COUNT(r.bitmap)) == 0);
    check_receive(&r, DECRYPT_AT_WINDOW, false, (const uint8_t *) "hello", c, sizeof c, 7, NULL, 0);
    CHECK(r.window.max_msg_id == 7);
    check_receive(&r, DECRYPT_AT_WINDOW, false, NULL, c, sizeof c, 7, NULL, 0);
    watch(&r, sizeof r);
    watch_output(m, sizeof m);
    CHECK_MISUSE(BAD_STATE, receive(&r, ADMIT_AT, m, sizeof m, c, sizeof c, 8, NULL, 0));
}

static void
test_replay_misuse(void)
{
    hydro_replay_window win;
    uint64_t            bitmap[4];

    watch_output(&win, sizeof win);
    watch_output(bitmap, sizeof bitmap);
    CHECK_MISUSE(BAD_ARGUMENT, hydro_replay_init(NULL, bitmap, 4));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_replay_init(&win, NULL, 4));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_replay_init(&win, bitmap, 0));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_replay_init(&win, bitmap, 1));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_replay_init(&win, bitmap, SIZE_MAX / sizeof(uint64_t) + 1));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_replay_init_floor(&win, bitmap, 1, 1));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_replay_accept(NULL, 1));
}

typedef struct replay_model {
    uint64_t accepted[1000];
    size_t   count;
    uint64_t max;
    uint64_t width;
    uint64_t floor;
    bool     has_floor;
} replay_model;

static bool
model_replay_accept(replay_model *model, uint64_t msg_id)
{
    size_t i;

    if ((model->has_floor && msg_id <= model->floor) ||
        (model->count > 0 && msg_id < model->max && model->max - msg_id >= model->width)) {
        return false;
    }
    for (i = 0; i < model->count; i++) {
        if (model->accepted[i] == msg_id) {
            return false;
        }
    }
    model->max = model->count == 0 || msg_id > model->max ? msg_id : model->max;
    model->accepted[model->count++] = msg_id;

    return true;
}

static uint64_t
random_msg_id(const replay_model *model)
{
    const uint64_t max = model->max;

    switch (prng_below(16)) {
    case 0:
        return max - model->width - 1 + prng_below(3);
    case 1:
        return max + 64 * prng_below(6);
    case 2:
        return max + prng_below((size_t) (3 * model->width));
    case 3:
        return model->count > 0 ? model->accepted[prng_below(model->count)] : 0;
    case 4:
        return model->floor + prng_below(3) - 1;
    case 5:
        return prng_below(20) == 0 ? max + (prng() >> (1 + prng_below(63))) : max + 1;
    case 6:
    case 7:
    case 8:
        return max + 1 + prng_below(3);
    default:
        return max - prng_below((size_t) model->width + 70);
    }
}

static void
check_replay_model(size_t word_count, uint64_t start, bool has_floor)
{
    const size_t        size     = (word_count + 1) * sizeof(uint64_t);
    uint64_t           *bitmap   = allocate(size);
    replay_model        model    = { .floor = start, .has_floor = has_floor };
    hydro_replay_window expected = { .bitmap = bitmap, .word_count = word_count };
    hydro_replay_window win;
    uint64_t            msg_id;
    size_t              i;

    set_context("word_count=%zu start=%llx has_floor=%d", word_count, (unsigned long long) start,
                has_floor);
    memset(bitmap, FILLER, size);
    memset(&win, FILLER, sizeof win);
    model.width = (uint64_t) (word_count - 1) * 64;
    if (has_floor) {
        CHECK(hydro_replay_init_floor(&win, bitmap, word_count, start) == 0);
        expected.has_floor = 1;
        expected.floor_id  = start;
    } else {
        CHECK(hydro_replay_init(&win, bitmap, word_count) == 0);
    }
    CHECK(memcmp(&win, &expected, sizeof win) == 0);
    CHECK(is_filled(bitmap, 0, word_count * sizeof bitmap[0]));

    for (i = 0; i < COUNT(model.accepted); i++) {
        msg_id = i < 2 ? start + i * prng_below(100) : random_msg_id(&model);
        if (model_replay_accept(&model, msg_id)) {
            CHECK(hydro_replay_accept(&win, msg_id) == 0);
            CHECK(win.has_max == 1 && win.max_msg_id == model.max);
        } else {
            watch(&win, sizeof win);
            watch(bitmap, size);
            CHECK_FAILS(hydro_replay_accept(&win, msg_id));
            unwatch();
        }
    }
    CHECK(is_filled(&bitmap[word_count], FILLER, sizeof bitmap[0]));
    free(bitmap);
}

static void
test_replay_model(void)
{
    static const size_t word_counts[] = { 2, 3, 4, 5, 8, 128 };
    size_t              i;
    int                 has_floor;

    for (i = 0; i < COUNT(word_counts); i++) {
        for (has_floor = 0; has_floor < 2; has_floor++) {
            check_replay_model(word_counts[i], 0, has_floor);
            check_replay_model(word_counts[i], prng(), has_floor);
            check_replay_model(word_counts[i], prng() >> 32, has_floor);
            check_replay_model(word_counts[i], UINT64_MAX - 2000, has_floor);
        }
        check_replay_model(word_counts[i], UINT64_MAX, true);
    }
}

/* `m` is what the box contains, or NULL if it must be rejected. */
static void
check_open_box(bool in_place, const uint8_t *m, const uint8_t *c, size_t clen, const uint8_t *keys,
               size_t key_count)
{
    const size_t   mlen = clen - BOXBYTES;
    const int      ret  = m != NULL ? 0 : -1;
    uint8_t       *buf  = new_buffer(clen);
    const uint8_t *in   = in_place ? buf : c;
    uint8_t       *out  = in_place || mlen > 0 ? buf : NULL;
    const size_t   size = in_place ? clen : mlen;
    int            i;

    if (in_place) {
        memcpy(buf, c, clen);
    }
    watch_buffer(buf, clen);
    for (i = key_count == 1 ? 0 : 1; i < 2; i++) {
        expect_zeros(buf, mlen);
        if (m != NULL) {
            memcpy(expected_memory(buf, mlen), m, mlen);
        }
        CHECK_RETURNS(ret, i == 0 ? hydro_secretbox_decrypt(out, size, in, clen, 5, ctx, keys)
                                  : hydro_secretbox_decrypt_keyring(out, size, in, clen, 5, ctx,
                                                                    keys, key_count));
    }
    unwatch();
    free_buffer(buf);
}

static void
check_box(size_t mlen, size_t k, bool in_place)
{
    const size_t   clen = mlen + BOXBYTES;
    uint8_t       *m    = new_buffer(mlen);
    uint8_t       *c    = new_buffer(clen);
    const uint8_t *in   = in_place ? c : mlen > 0 ? m : NULL;
    size_t         i;

    set_context("mlen=%zu k=%zu in_place=%d", mlen, k, in_place);
    fill(m, mlen);
    memcpy(c, m, mlen);
    watch_buffer(c, clen);
    CHECK_MISUSE(BAD_LENGTH, hydro_secretbox_encrypt(c, clen - 1, in, mlen, 5, ctx, ring[k]));
    unwatch();
    CHECK(hydro_secretbox_encrypt(c, clen, in, mlen, 5, ctx, ring[k]) == 0);
    CHECK(guards_ok(c, clen) && guards_ok(m, mlen));
    if (mlen > 0) {
        watch_buffer(c, clen);
        CHECK_REFUSED(hydro_secretbox_decrypt(c, mlen - 1, c, clen, 5, ctx, ring[k]));
        CHECK_REFUSED(hydro_secretbox_decrypt_keyring(c, mlen - 1, c, clen, 5, ctx, ring[0],
                                                      COUNT(ring)));
        unwatch();
    }

    check_open_box(in_place, m, c, clen, ring[k], 1);
    check_open_box(in_place, m, c, clen, ring[0], k + 1);
    check_open_box(in_place, m, c, clen, ring[0], COUNT(ring));
    if (k > 0) {
        check_open_box(in_place, NULL, c, clen, ring[0], k);
    }
    /* Everything but the middle of the message. */
    for (i = 0; i < clen; i = i == BOXBYTES - TAGBYTES && mlen > 1 ? i + mlen - 1 : i + 1) {
        c[i] ^= (uint8_t) (1 << (i % 8));
        check_open_box(in_place, NULL, c, clen, ring[0], COUNT(ring));
        c[i] ^= (uint8_t) (1 << (i % 8));
    }
    free_buffer(m);
    free_buffer(c);
}

static void
test_secretbox(void)
{
    static const size_t mlens[] = { 0, 1, 29, 200, 9000 };
    size_t              i, k;

    for (i = 0; i < COUNT(mlens); i++) {
        for (k = 0; k < COUNT(ring); k++) {
            check_box(mlens[i], k, false);
            check_box(mlens[i], k, true);
        }
    }
}

static void
test_secretbox_misuse(void)
{
    const uint8_t *test = (const uint8_t *) "test";
    uint8_t        c[BOXBYTES + 4], m[BOXBYTES + 4];
    size_t         i, max;

    seal_raw_box(c, test, 4, 5, ctx, key);
    check_open_box(false, test, c, sizeof c, key, 1);
    seal_raw_box(c, test, 4, 5, ctx, bad_key);
    check_open_box(false, NULL, c, sizeof c, bad_key, 1);

    watch_output(c, sizeof c);
    watch_output(m, sizeof m);
    CHECK_MISUSE(BAD_ARGUMENT, hydro_secretbox_encrypt(NULL, SIZE_MAX, m, SIZE_MAX, 5, ctx, key));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_secretbox_encrypt(c, sizeof c, NULL, SIZE_MAX, 5, ctx, key));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_secretbox_encrypt(c, sizeof c, m, SIZE_MAX, 5, NULL, key));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_secretbox_encrypt(c, sizeof c, m, SIZE_MAX, 5, ctx, NULL));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_secretbox_encrypt(c, sizeof c, m, 4, 5, ctx, bad_key));
    max = SIZE_MAX; /* The compiler must not see that `c` is smaller. */
    CHECK_MISUSE(BAD_LENGTH, hydro_secretbox_encrypt(c, max, m, max - BOXBYTES + 1, 5, ctx, key));

    i = SIZE_MAX / HYDRO_KEYBYTES + 1;
    CHECK_REFUSED(hydro_secretbox_decrypt_keyring(NULL, 0, c, BOXBYTES + 1, 5, ctx, key, 1));
    CHECK_MISUSE(BAD_ARGUMENT,
                 hydro_secretbox_decrypt_keyring(NULL, 1, c, BOXBYTES, 5, ctx, key, 1));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_secretbox_decrypt_keyring(m, sizeof m, NULL, sizeof c, 5, ctx,
                                                               key, 1));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_secretbox_decrypt_keyring(m, sizeof m, c, 1, 5, NULL, key, 1));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_secretbox_decrypt_keyring(m, sizeof m, c, 1, 5, ctx, NULL, 1));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_secretbox_decrypt_keyring(m, sizeof m, c, 1, 5, ctx, key, 0));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_secretbox_decrypt_keyring(m, sizeof m, c, 1, 5, ctx, key, i));
    for (i = 0; i < BOXBYTES; i++) {
        CHECK_REFUSED(hydro_secretbox_decrypt(c, max, c, i, 5, ctx, key));
        CHECK_MISUSE(BAD_ARGUMENT, hydro_secretbox_decrypt(NULL, max, c, i, 5, ctx, key));
        CHECK_REFUSED(hydro_secretbox_decrypt_keyring(c, max, c, i, 5, ctx, key, 1));
    }
}

static void
test_hash_updates(void)
{
    uint8_t         *in = new_buffer(lengths[COUNT(lengths) - 1]);
    const uint8_t   *hash_key;
    hydro_hash_state state, copy;
    uint8_t          expected[300], out[300];
    size_t           len, out_len, max_step;
    size_t           pos, n;
    size_t           i;

    fill(in, lengths[COUNT(lengths) - 1]);
    for (i = 0; i < 1000; i++) {
        len      = lengths[i % COUNT(lengths)];
        out_len  = HYDRO_HASH_BYTES_MIN + prng_below(200);
        max_step = (size_t) 8 << prng_below(12);
        hash_key = prng_below(2) == 0 ? key : NULL;
        set_context("i=%zu len=%zu out_len=%zu max_step=%zu", i, len, out_len, max_step);
        memset(expected, FILLER, sizeof expected);
        memset(out, FILLER, sizeof out);
        memset(&state, FILLER, sizeof state);
        CHECK(hydro_hash_hash(expected, out_len, len > 0 ? in : NULL, len, ctx, hash_key) == 0);
        CHECK(hydro_hash_init(&state, ctx, hash_key) == 0);
        CHECK(hydro_hash_update(&state, NULL, 0) == 0);
        for (pos = 0; pos < len; pos += n) {
            n = 1 + prng_below(max_step);
            n = n < len - pos ? n : len - pos;
            CHECK(hydro_hash_update(&state, &in[pos], n) == 0);
        }
        copy = state;
        CHECK(hydro_hash_final(&state, out, out_len) == 0);
        CHECK(memcmp(out, expected, sizeof out) == 0);
        CHECK(is_filled(&out[out_len], FILLER, sizeof out - out_len));
        CHECK(is_filled(&state, 0, sizeof state));

        n = prng_below(len + 1);
        CHECK(hydro_hash_update(&copy, in, n) == 0);
        CHECK(hydro_hash_final(&copy, out, 32) == 0);
        CHECK(hydro_hash_init(&state, ctx, hash_key) == 0);
        CHECK(hydro_hash_update(&state, in, len) == 0);
        CHECK(hydro_hash_update(&state, in, n) == 0);
        CHECK(hydro_hash_final(&state, expected, 32) == 0);
        CHECK(memcmp(out, expected, 32) == 0);
    }
    free_buffer(in);
}

static void
test_hash_misuse(void)
{
    hydro_hash_state state;
    uint8_t          out[40];

    watch_output(&state, sizeof state);
    watch_output(out, sizeof out);
    CHECK_MISUSE(BAD_ARGUMENT, hydro_hash_init(NULL, ctx, NULL));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_hash_init(&state, NULL, NULL));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_hash_hash(NULL, 1, "in", 2, ctx, NULL));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_hash_hash(out, 1, NULL, 2, ctx, NULL));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_hash_hash(out, 1, "in", 2, NULL, NULL));
    CHECK_MISUSE(BAD_LENGTH, hydro_hash_hash(out, 0, "in", 2, ctx, NULL));
    CHECK_MISUSE(BAD_LENGTH, hydro_hash_hash(out, 15, "in", 2, ctx, NULL));
    expect_zeros(&state, sizeof state);
    CHECK_FAILS(hydro_hash_init(&state, ctx, bad_key));
    expect_zeros(out, 30);
    CHECK_FAILS(hydro_hash_hash(out, 30, "in", 2, ctx, bad_key));
    unwatch();

    memset(&state, 0, sizeof state);
    watch(&state, sizeof state);
    watch(out, sizeof out);
    CHECK_MISUSE(BAD_ARGUMENT, hydro_hash_update(NULL, "in", 2));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_hash_update(&state, NULL, 2));
    CHECK_MISUSE(BAD_STATE, hydro_hash_update(&state, "in", 2));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_hash_final(NULL, out, 1));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_hash_final(&state, NULL, 1));
    CHECK_MISUSE(BAD_LENGTH, hydro_hash_final(&state, out, 0));
    CHECK_MISUSE(BAD_LENGTH, hydro_hash_final(&state, out, 15));
    CHECK_MISUSE(BAD_STATE, hydro_hash_final(&state, out, 32));
}

static void
test_kdf(void)
{
    uint8_t subkey[HYDRO_KEYBYTES];
    uint8_t out[40];

    /* Another identifier that would be 0. */
#if HYDRO_SUITE_ID == 0x01
    CHECK(hydro_kdf_derive(subkey, 1596434355, ctx, key) == 0 && hydro_header_key_id(subkey) == 1);
#endif
    memset(out, FILLER, sizeof out);
    CHECK(hydro_kdf_derive_bytes(out, 30, 5, ctx, key) == 0 && is_filled(&out[30], FILLER, 10));
    CHECK(hydro_kdf_derive_bytes(NULL, 0, 5, ctx, key) == 0);

    watch_output(subkey, sizeof subkey);
    watch_output(out, sizeof out);
    CHECK_MISUSE(BAD_ARGUMENT, hydro_kdf_derive(NULL, 5, ctx, key));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_kdf_derive(subkey, 5, NULL, key));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_kdf_derive(subkey, 5, ctx, NULL));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_kdf_derive_bytes(NULL, 32, 5, ctx, key));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_kdf_derive_bytes(out, 32, 5, NULL, key));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_kdf_derive_bytes(out, 32, 5, ctx, NULL));
#if SIZE_MAX == UINT64_MAX
    CHECK_MISUSE(BAD_LENGTH, hydro_kdf_derive_bytes(out, SIZE_MAX - TAGBYTES + 1, 5, ctx, key));
#endif
    expect_zeros(subkey, sizeof subkey);
    CHECK_FAILS(hydro_kdf_derive(subkey, 5, ctx, bad_key));
    expect_zeros(out, 30);
    CHECK_FAILS(hydro_kdf_derive_bytes(out, 30, 5, ctx, bad_key));
}

static void
test_pwhash_deterministic(void)
{
    const uint8_t salt[HYDRO_PWHASH_SALTBYTES] = { 0 };
    uint8_t       dk[HYDRO_KEYBYTES];
    uint8_t       out[40];

    memset(out, FILLER, sizeof out);
    CHECK(hydro_pwhash_deterministic_bytes(out, 30, NULL, 0, ctx, key, salt, 5) == 0);
    CHECK(is_filled(&out[30], FILLER, sizeof out - 30));
    CHECK(hydro_pwhash_deterministic_bytes(NULL, 0, "pass", 4, ctx, key, salt, 5) == 0);

    watch_output(dk, sizeof dk);
    watch_output(out, sizeof out);
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_deterministic(NULL, "pass", 4, ctx, key, salt, 5));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_deterministic(dk, NULL, 4, ctx, key, salt, 5));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_deterministic(dk, "pass", 4, NULL, key, salt, 5));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_deterministic(dk, "pass", 4, ctx, key, NULL, 5));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_deterministic(dk, "pass", 4, ctx, key, salt, 0));
    CHECK_MISUSE(BAD_ARGUMENT,
                 hydro_pwhash_deterministic_bytes(NULL, 9, "pass", 4, ctx, key, salt, 5));
    CHECK_MISUSE(BAD_ARGUMENT,
                 hydro_pwhash_deterministic_bytes(out, 9, NULL, 4, ctx, key, salt, 5));
    CHECK_MISUSE(BAD_ARGUMENT,
                 hydro_pwhash_deterministic_bytes(out, 9, "pass", 4, NULL, key, salt, 5));
    CHECK_MISUSE(BAD_ARGUMENT,
                 hydro_pwhash_deterministic_bytes(out, 9, "pass", 4, ctx, key, NULL, 5));
    CHECK_MISUSE(BAD_ARGUMENT,
                 hydro_pwhash_deterministic_bytes(out, 9, "pass", 4, ctx, key, salt, 0));
    expect_zeros(dk, sizeof dk);
    CHECK_FAILS(hydro_pwhash_deterministic(dk, "pass", 4, ctx, bad_key, salt, 5));
    expect_zeros(out, 9);
    CHECK_FAILS(hydro_pwhash_deterministic_bytes(out, 9, "pass", 4, ctx, bad_key, salt, 5));
}

#define PARAMSBYTES (HYDRO_PWHASH_STOREDBYTES - BOXBYTES)
#define PARAMS_BASE 3
#define PARAMS_CURR 11

static const char pwhash_ctx[] = "hydro_pw";

static void
make_record(uint8_t stored[HYDRO_PWHASH_STOREDBYTES], const uint8_t mk[HYDRO_KEYBYTES])
{
    CHECK(hydro_pwhash_create(stored, NULL, "pass", 4, NULL, mk, OPSLIMIT) == 0);
}

static bool
info_is(const hydro_pwhash_info *info, uint64_t base, uint64_t curr, uint64_t effective,
        size_t master_key_index)
{
    return info->opslimit_base == base && info->opslimit_curr == curr &&
           info->effective_opslimit == effective && info->master_key_index == master_key_index &&
           info->needs_rebase == (base < effective);
}

static void
check_unusable_record(uint8_t stored[HYDRO_PWHASH_STOREDBYTES], const uint8_t *mks, size_t mk_count)
{
    const size_t      len = HYDRO_PWHASH_STOREDBYTES;
    hydro_pwhash_info info;
    uint8_t           static_key[HYDRO_KEYBYTES];

    watch(stored, len);
    watch_output(static_key, sizeof static_key);
    CHECK_FAILS(hydro_pwhash_verify_keyring(stored, len, "pass", 4, mks, mk_count, 1000));
    expect_zeros(static_key, sizeof static_key);
    CHECK_FAILS(hydro_pwhash_derive_static_key(static_key, stored, len, "pass", 4, ctx, mks, 1000));
    CHECK_FAILS(hydro_pwhash_reencrypt(stored, len, mks, key));
    CHECK_FAILS(hydro_pwhash_upgrade(stored, len, mks, 1000));
    memset(&info, FILLER, sizeof info);
    CHECK_FAILS(hydro_pwhash_inspect(&info, stored, len, mks, mk_count, 1000));
    CHECK(info_is(&info, 0, 0, 0, SIZE_MAX));
    unwatch();
}

static void
test_pwhash_records(void)
{
    static const struct {
        const char *what;
        size_t      offset;
        uint8_t     value;
    } changes[] = {
        { "reserved byte 0", 0, 1 },
        { "reserved byte 1", 1, 1 },
        { "reserved byte 2", 2, 1 },
        { "opslimit_base = 0", PARAMS_BASE, 0 },
        { "opslimit_base > opslimit_curr", PARAMS_BASE, OPSLIMIT + 1 },
    };
    uint8_t stored[HYDRO_PWHASH_STOREDBYTES];
    uint8_t params[PARAMSBYTES];
    uint8_t before;
    size_t  i;

    make_record(stored, key);
    CHECK(hydro_secretbox_decrypt(params, sizeof params, stored, sizeof stored, 0, pwhash_ctx,
                                  key) == 0);
    for (i = 0; i < COUNT(changes); i++) {
        set_context("%s", changes[i].what);
        before                    = params[changes[i].offset];
        params[changes[i].offset] = changes[i].value;
        CHECK(hydro_secretbox_encrypt(stored, sizeof stored, params, sizeof params, 0, pwhash_ctx,
                                      key) == 0);
        check_unusable_record(stored, key, 1);
        params[changes[i].offset] = before;
    }
    set_context("key of another suite");
    seal_raw_box(stored, params, sizeof params, 0, pwhash_ctx, bad_key);
    check_unusable_record(stored, bad_key, 1);
}

static void
test_pwhash_create(void)
{
    uint8_t stored[HYDRO_PWHASH_STOREDBYTES];
    uint8_t sk[HYDRO_KEYBYTES];

    CHECK(hydro_pwhash_create(stored, NULL, NULL, 0, NULL, key, 1) == 0);
    CHECK(hydro_pwhash_verify(stored, sizeof stored, NULL, 0, key, 1) == 0);

    watch_output(stored, sizeof stored);
    watch_output(sk, sizeof sk);
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_create(NULL, sk, "pass", 4, ctx, key, 5));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_create(stored, NULL, "pass", 4, ctx, key, 5));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_create(stored, sk, "pass", 4, NULL, key, 5));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_create(stored, sk, NULL, 4, ctx, key, 5));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_create(stored, sk, "pass", 4, ctx, NULL, 5));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_create(stored, sk, "pass", 4, ctx, key, 0));
    expect_zeros(stored, sizeof stored);
    expect_zeros(sk, sizeof sk);
    CHECK_FAILS(hydro_pwhash_create(stored, sk, "pass", 4, ctx, bad_key, 5));
    expect_zeros(stored, sizeof stored);
    CHECK_FAILS(hydro_pwhash_create(stored, NULL, "pass", 4, NULL, bad_key, 5));
}

static void
test_pwhash_misuse(void)
{
    const size_t      len      = HYDRO_PWHASH_STOREDBYTES;
    const size_t      too_many = SIZE_MAX / HYDRO_KEYBYTES + 1;
    hydro_pwhash_info info;
    uint8_t           rec[HYDRO_PWHASH_STOREDBYTES + 1];
    uint8_t           out[HYDRO_KEYBYTES];
    size_t            i;

    watch_output(rec, sizeof rec);
    watch_output(out, sizeof out);
    watch_output(&info, sizeof info);
    for (i = len - 1; i <= len + 1; i += 2) {
        set_context("stored_len=%zu", i);
        CHECK_REFUSED(hydro_pwhash_verify(rec, i, "pass", 4, key, 20));
        CHECK_REFUSED(hydro_pwhash_verify_keyring(rec, i, "pass", 4, key, 1, 20));
        CHECK_REFUSED(hydro_pwhash_derive_static_key(out, rec, i, "pass", 4, ctx, key, 20));
        CHECK_REFUSED(hydro_pwhash_reencrypt(&rec[sizeof rec - i], i, key, key));
        CHECK_REFUSED(hydro_pwhash_upgrade(&rec[sizeof rec - i], i, key, 20));
        CHECK_REFUSED(hydro_pwhash_inspect(&info, rec, i, key, 1, 20));
    }
    set_context("arguments, that are checked before the length");
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_verify_keyring(NULL, 1, "pass", 4, key, 1, 20));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_verify_keyring(rec, 1, NULL, 4, key, 1, 20));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_verify_keyring(rec, 1, "pass", 4, NULL, 1, 20));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_verify_keyring(rec, 1, "pass", 4, key, 0, 20));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_verify_keyring(rec, 1, "pass", 4, key, too_many, 20));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_verify_keyring(rec, 1, "pass", 4, key, 1, 0));
    CHECK_MISUSE(BAD_ARGUMENT,
                 hydro_pwhash_derive_static_key(NULL, rec, 1, "pass", 4, ctx, key, 20));
    CHECK_MISUSE(BAD_ARGUMENT,
                 hydro_pwhash_derive_static_key(out, NULL, 1, "pass", 4, ctx, key, 20));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_derive_static_key(out, rec, 1, NULL, 4, ctx, key, 20));
    CHECK_MISUSE(BAD_ARGUMENT,
                 hydro_pwhash_derive_static_key(out, rec, 1, "pass", 4, NULL, key, 20));
    CHECK_MISUSE(BAD_ARGUMENT,
                 hydro_pwhash_derive_static_key(out, rec, 1, "pass", 4, ctx, NULL, 20));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_derive_static_key(out, rec, 1, "pass", 4, ctx, key, 0));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_reencrypt(NULL, 1, key, key));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_reencrypt(rec, 1, NULL, key));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_reencrypt(rec, 1, key, NULL));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_upgrade(NULL, 1, key, 20));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_upgrade(rec, 1, NULL, 20));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_upgrade(rec, 1, key, 0));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_inspect(NULL, rec, 1, key, 1, 20));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_inspect(&info, NULL, 1, key, 1, 20));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_inspect(&info, rec, 1, NULL, 1, 20));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_inspect(&info, rec, 1, key, 0, 20));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_inspect(&info, rec, 1, key, too_many, 20));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pwhash_inspect(&info, rec, 1, key, 1, 0));
}

static void
test_pwhash_inspect(void)
{
    const size_t      len = HYDRO_PWHASH_STOREDBYTES;
    hydro_pwhash_info info;
    uint8_t           rec[HYDRO_PWHASH_STOREDBYTES];
    uint8_t           params[PARAMSBYTES];
    size_t            k;

    for (k = 0; k < COUNT(ring); k++) {
        set_context("key %zu", k);
        make_record(rec, ring[k]);
        CHECK_DRAWS(0, CHECK(hydro_pwhash_inspect(&info, rec, len, ring[0], COUNT(ring), 1) == 0));
        CHECK(info_is(&info, OPSLIMIT, OPSLIMIT, OPSLIMIT, k));
        CHECK(hydro_pwhash_verify_keyring(rec, len, "pass", 4, ring[0], COUNT(ring), OPSLIMIT) ==
              0);
        if (k > 0) {
            check_unusable_record(rec, ring[0], k);
        }
    }

    set_context("targets");
    make_record(rec, key);
    CHECK(hydro_pwhash_inspect(&info, rec, len, key, 1, OPSLIMIT + 1) == 0);
    CHECK(info_is(&info, OPSLIMIT, OPSLIMIT, OPSLIMIT + 1, 0));
    CHECK(hydro_pwhash_upgrade(rec, len, key, OPSLIMIT + 5) == 0);
    CHECK(hydro_pwhash_inspect(&info, rec, len, key, 1, OPSLIMIT) == 0);
    CHECK(info_is(&info, OPSLIMIT, OPSLIMIT + 5, OPSLIMIT + 5, 0));

    /* The functions that must not run the chain would never return. */
    set_context("huge limits");
    CHECK(hydro_secretbox_decrypt(params, sizeof params, rec, len, 0, pwhash_ctx, key) == 0);
    store64_le(&params[PARAMS_BASE], UINT64_MAX - 1);
    store64_le(&params[PARAMS_CURR], UINT64_MAX);
    CHECK(hydro_secretbox_encrypt(rec, len, params, sizeof params, 0, pwhash_ctx, key) == 0);
    CHECK(hydro_pwhash_inspect(&info, rec, len, key, 1, 5) == 0);
    CHECK(info_is(&info, UINT64_MAX - 1, UINT64_MAX, UINT64_MAX, 0));
    CHECK(hydro_pwhash_verify(rec, len, "pass", 4, key, UINT64_MAX - 1) == -1);
    CHECK(hydro_pwhash_upgrade(rec, len, key, UINT64_MAX - 1) == -1);
}

static void
test_pwhash_updates(void)
{
    const size_t len = HYDRO_PWHASH_STOREDBYTES;
    uint8_t      rec[HYDRO_PWHASH_STOREDBYTES];
    uint8_t      static_key[HYDRO_KEYBYTES], derived[HYDRO_KEYBYTES];

    CHECK(hydro_pwhash_create(rec, static_key, "pass", 4, ctx, key, OPSLIMIT) == 0);
    CHECK(hydro_pwhash_upgrade(rec, len, key, OPSLIMIT + 7) == 0);
    watch(rec, len);
    watch_output(derived, sizeof derived);
    CHECK_FAILS(hydro_pwhash_upgrade(rec, len, key, OPSLIMIT + 6));
    CHECK_FAILS(hydro_pwhash_verify(rec, len, "pass", 4, key, OPSLIMIT + 6));
    CHECK_WORKS(hydro_pwhash_verify(rec, len, "pass", 4, key, OPSLIMIT + 7));
    CHECK_FAILS(hydro_pwhash_verify(rec, len, "pasS", 4, key, OPSLIMIT + 7));
    expect_zeros(derived, sizeof derived);
    CHECK_FAILS(hydro_pwhash_derive_static_key(derived, rec, len, "pasS", 4, ctx, key, 1000));
    CHECK_FAILS(hydro_pwhash_reencrypt(rec, len, key, bad_key));
    unwatch();

    CHECK(hydro_pwhash_upgrade(rec, len, key, OPSLIMIT + 20) == 0);
    CHECK(hydro_pwhash_reencrypt(rec, len, key, ring[0]) == 0);
    check_unusable_record(rec, key, 1);
    CHECK(hydro_pwhash_derive_static_key(derived, rec, len, "pass", 4, ctx, ring[0],
                                         OPSLIMIT + 20) == 0);
    CHECK(memcmp(derived, static_key, sizeof derived) == 0);
}

static void
test_random(void)
{
    uint8_t out[1000 + 1], out2[16];
    uint8_t seed[HYDRO_SEEDBYTES] = { 0 };
    int     i;

    CHECK(hydro_init() == 0);
    CHECK_DRAWS(0, hydro_random_buf(NULL, 0));
    CHECK_DRAWS(0, CHECK(hydro_random_uniform(0) == 0 && hydro_random_uniform(1) == 0));
    CHECK_DRAWS(1, sink = (int) hydro_random_u32());
    for (i = 0; i < 20; i++) {
        CHECK_DRAWS(1, CHECK(hydro_random_uniform(0x80000001U) <= 0x80000000U));
    }
    memset(out, FILLER, sizeof out);
    CHECK_DRAWS(1, hydro_random_buf(out, 1000));
    CHECK(!is_filled(&out[1000 - 16], FILLER, 16) && out[1000] == FILLER);
    hydro_random_buf(out2, sizeof out2);
    CHECK(memcmp(out, out2, sizeof out2) != 0);

    memset(out, FILLER, sizeof out);
    hydro_random_buf_deterministic(out, 300, seed);
    CHECK(is_filled(&out[300], FILLER, sizeof out - 300));
    hydro_random_buf_deterministic(NULL, 0, seed);
    watch(out, sizeof out);
    CHECK_ABORTS(BAD_ARGUMENT, hydro_random_buf(NULL, 1));
    CHECK_ABORTS(BAD_ARGUMENT, hydro_random_inject_entropy(NULL, 1));
    CHECK_ABORTS(BAD_ARGUMENT, hydro_random_buf_deterministic(NULL, 1, seed));
    CHECK_ABORTS(BAD_ARGUMENT, hydro_random_buf_deterministic(out, 32, NULL));
}

#ifdef REPRODUCIBLE_DRBG
typedef struct drbg_model {
    hydro_session session;
    uint64_t      counter;
} drbg_model;

static void
model_drbg_seed(drbg_model *model, const uint8_t seed[HYDRO_SEEDBYTES])
{
    uint8_t block[9] = { HYDRO_SUITE_ID, 'h', 'y', 'd', 'r', 'o', 'r', 'n', 'g' };

    start_raw_session(&model->session, seed, block, sizeof block);
    model->counter = 0;
}

static void
model_drbg_mix(drbg_model *model, const void *in, size_t len)
{
    hydro_session_absorb(&model->session, in, len);
    hydro_session_ratchet(&model->session);
}

static void
model_drbg_draw(drbg_model *model, uint8_t *out, size_t len)
{
    uint8_t counter_le[8];

    store64_le(counter_le, model->counter);
    hydro_session_absorb(&model->session, counter_le, sizeof counter_le);
    CHECK(hydro_session_squeeze(&model->session, out, len) == 0);
    hydro_session_ratchet(&model->session);
    if (model->counter++ == UINT64_MAX) {
        model_drbg_mix(model, "rng_epoc", 8);
    }
}

static uint32_t
model_drbg_u32(drbg_model *model)
{
    uint8_t raw[4];

    model_drbg_draw(model, raw, sizeof raw);

    return raw[0] | (uint32_t) raw[1] << 8 | (uint32_t) raw[2] << 16 | (uint32_t) raw[3] << 24;
}

static void
restart_with_model(drbg_model *model)
{
    uint8_t seed[HYDRO_SEEDBYTES];

    restart_drbg();
    make_seed(seed, 0);
    model_drbg_seed(model, seed);
#    ifdef HYDRO_NO_PLATFORM_TRNG
    hydro_session_ratchet(&model->session);
#    endif
}

static void
check_draws(drbg_model *model)
{
    /* Draws start after a tag, so 127 - T to 129 - T stop just before, at and just after the end of the first block. */
    static const size_t lens[] = {
        1, 4, 32, 127 - HYDRO_TAGBYTES, 128 - HYDRO_TAGBYTES, 129 - HYDRO_TAGBYTES, 1000
    };
    uint8_t             out[1000], expected[1000];
    size_t              i;

    for (i = 0; i < COUNT(lens); i++) {
        CHECK_DRAWS(1, hydro_random_buf(out, lens[i]));
        model_drbg_draw(model, expected, lens[i]);
        CHECK(memcmp(out, expected, lens[i]) == 0);
    }
    CHECK(hydro_random_u32() == model_drbg_u32(model));
}

static void
test_drbg(void)
{
    static const uint32_t bounds[] = { 2, 3, 1000, 0x80000001U, 0xffffffffU };
    drbg_model            model;
    uint8_t               in[9000];
#    ifdef HYDRO_CUSTOM_RANDOM
    uint8_t seed[HYDRO_SEEDBYTES];
#    endif
    uint32_t r;
    size_t   i, j;

    restart_with_model(&model);
    CHECK_DRAWS(1, CHECK(hydro_init() == 0));
    check_draws(&model);
    CHECK_DRAWS(1, CHECK(hydro_init() == 0));
    check_draws(&model);
    for (i = 0; i < COUNT(bounds); i++) {
        set_context("upper_bound=%lu", (unsigned long) bounds[i]);
        for (j = 0; j < 50; j++) {
            do {
                r = model_drbg_u32(&model);
            } while (r < ((uint64_t) 1 << 32) % bounds[i]);
            CHECK(hydro_random_uniform(bounds[i]) == r % bounds[i]);
        }
    }

    set_context("mixing");
    fill(in, sizeof in);
    hydro_random_inject_entropy(NULL, 0);
    check_draws(&model);
    for (i = 1; i <= sizeof in; i = i * 3 + 5) {
        CHECK_DRAWS(1, hydro_random_inject_entropy(in, i));
        model_drbg_mix(&model, in, i);
        check_draws(&model);
    }
    CHECK_DRAWS(1, hydro_random_ratchet());
    hydro_session_ratchet(&model.session);
    check_draws(&model);

#    ifdef HYDRO_CUSTOM_RANDOM
    CHECK(entropy_calls == 1);
    CHECK_DRAWS(1, hydro_random_reseed());
    CHECK(entropy_calls == 2);
    make_seed(seed, 1);
    model_drbg_mix(&model, seed, sizeof seed);
    model.counter = 0;
    check_draws(&model);
#    else
    CHECK_ABORTS(UNSPECIFIED, hydro_random_reseed());
#    endif
}

/*
 * What is called first, in a process where the DRBG doesn't have a seed yet.
 * The other values are how many bytes of entropy to inject.
 */
enum { FIRST_INIT = -4, FIRST_DRAW, FIRST_RATCHET, FIRST_RESEED };

#    ifdef HYDRO_CUSTOM_RANDOM
static const int first_calls[] = { FIRST_INIT, FIRST_DRAW, FIRST_RATCHET, FIRST_RESEED, 0, 8, 33 };

static void
check_first_call(int call)
{
    const unsigned int n = entropy_calls;
    drbg_model         model;
    uint8_t            seed[HYDRO_SEEDBYTES];
    uint8_t            in[33];

    set_context("first call: %d", call);
    fill(in, sizeof in);
    hydro_random_buf(NULL, 0);
    CHECK(hydro_random_uniform(1) == 0 && entropy_calls == n);
    make_seed(seed, n);
    model_drbg_seed(&model, seed);
    if (call == FIRST_INIT) {
        CHECK(hydro_init() == 0);
    } else if (call == FIRST_RATCHET) {
        hydro_random_ratchet();
        hydro_session_ratchet(&model.session);
    } else if (call == FIRST_RESEED) {
        hydro_random_reseed();
    } else if (call >= 0) {
        hydro_random_inject_entropy(in, (size_t) call);
        if (call > 0) {
            model_drbg_mix(&model, in, (size_t) call);
        }
    }
    check_draws(&model);
    CHECK(entropy_calls == n + 1);
}
#    else
static const int first_calls[] = { 32, 33 };

static void
check_first_call(int call)
{
    drbg_model model;
    uint8_t    in[33];

    set_context("first call: %d", call);
    fill(in, sizeof in);
    hydro_random_buf(NULL, 0);
    CHECK(hydro_random_uniform(1) == 0);
    CHECK_ABORTS(BAD_STATE, sink = (int) hydro_random_u32());
    CHECK_ABORTS(BAD_STATE, hydro_random_buf(in, 1));
    CHECK_ABORTS(BAD_ARGUMENT, hydro_random_buf(NULL, 1));
    CHECK_ABORTS(BAD_STATE, hydro_random_ratchet());
    CHECK_ABORTS(BAD_ARGUMENT, hydro_keygen(NULL));
    CHECK_ABORTS(UNSPECIFIED, hydro_random_reseed());
    CHECK_ABORTS(BAD_ARGUMENT, hydro_random_inject_entropy(NULL, 1));
    CHECK_ABORTS(UNSPECIFIED, hydro_random_inject_entropy(NULL, 0));
    CHECK_ABORTS(UNSPECIFIED, hydro_random_inject_entropy(in, 31));
    CHECK(hydro_init() == -1);

    hydro_random_inject_entropy(in, (size_t) call);
    CHECK(hydro_init() == 0);
    model_drbg_seed(&model, in);
    if (call > 32) {
        hydro_session_absorb(&model.session, &in[32], (size_t) call - 32);
    }
    hydro_session_ratchet(&model.session);
    check_draws(&model);
}
#    endif

static void
test_drbg_first_call(void)
{
    size_t i;

    for (i = 0; i < COUNT(first_calls); i++) {
        hydro_internal_test_rng_reset();
        check_first_call(first_calls[i]);
    }
}

static void
test_drbg_counter(void)
{
    drbg_model model;
#    ifdef HYDRO_INTERNAL_RNG_AUTO_RESEED
    static const uint64_t counters[] = { (uint64_t) 1 << 32, ((uint64_t) 1 << 32) + 1, UINT64_MAX };
    uint8_t               seed[HYDRO_SEEDBYTES];
    size_t                i;

    restart_with_model(&model);
    CHECK(hydro_init() == 0);
    model.counter = ((uint64_t) 1 << 32) - 1;
    hydro_internal_test_rng_set_counter(model.counter);
    CHECK(hydro_random_u32() == model_drbg_u32(&model) && entropy_calls == 1);
    for (i = 0; i < COUNT(counters); i++) {
        set_context("counter %zu", i);
        hydro_internal_test_rng_set_counter(counters[i]);
        make_seed(seed, entropy_calls);
        model_drbg_mix(&model, seed, sizeof seed);
        model.counter = 0;
        check_draws(&model);
        CHECK(entropy_calls == i + 2);
    }
    hydro_internal_test_rng_set_counter((uint64_t) 1 << 32);
    entropy_fails = true;
    CHECK_ABORTS(NO_MISUSE, sink = (int) hydro_random_u32());
    entropy_fails = false;
#    else
    restart_with_model(&model);
    CHECK(hydro_init() == 0);
    model.counter = ((uint64_t) 1 << 32) - 2;
    hydro_internal_test_rng_set_counter(model.counter);
    check_draws(&model);
    set_context("last counter");
    model.counter = UINT64_MAX - 3;
    hydro_internal_test_rng_set_counter(model.counter);
    check_draws(&model);
#    endif
}

#    ifdef HYDRO_CUSTOM_RANDOM
static void
test_drbg_failures(void)
{
    uint8_t out[HYDRO_SEEDBYTES] = { 0 };

    hydro_internal_test_rng_reset();
    entropy_fails = true;
    CHECK(hydro_init() == -1);
    CHECK_ABORTS(NO_MISUSE, sink = (int) hydro_random_u32());
    CHECK_ABORTS(NO_MISUSE, hydro_random_buf(out, sizeof out));
    CHECK_ABORTS(NO_MISUSE, hydro_random_inject_entropy(NULL, 0));
    CHECK_ABORTS(NO_MISUSE, hydro_random_ratchet());
    CHECK_ABORTS(NO_MISUSE, hydro_random_reseed());
    entropy_fails = false;

    entropy_is_zero = true;
    CHECK(hydro_init() == -1);
    CHECK_ABORTS(NO_MISUSE, hydro_random_reseed());
    entropy_is_zero = false;

    check_first_call(FIRST_INIT);
    entropy_fails = true;
    CHECK(hydro_init() == 0);
    sink = (int) hydro_random_u32();
    CHECK_ABORTS(NO_MISUSE, hydro_random_reseed());
    entropy_fails = false;
}
#    endif

#    if !HYDRO_INTERNAL_STRICT_C99
static void
run_in_child(void (*run)(int), int call)
{
    const pid_t child  = fork();
    int         status = 0;

    if (child == 0) {
        failures = 0;
        run(call);
        _exit(failures > 0 ? 1 : 0);
    }
    CHECK(child > 0 && waitpid(child, &status, 0) == child && status == 0);
}

#        ifdef HYDRO_CUSTOM_RANDOM
static void
check_without_entropy(int call)
{
    set_context("no entropy in the child");
    entropy_fails = true;
    CHECK_ABORTS(NO_MISUSE, hydro_random_ratchet());
    CHECK(hydro_init() == -1);
    entropy_fails = false;
    check_first_call(call);
}
#        endif

static void
test_drbg_fork(void)
{
    drbg_model parent;
    size_t     i;

    restart_with_model(&parent);
    check_draws(&parent);
    for (i = 0; i < COUNT(first_calls); i++) {
        run_in_child(check_first_call, first_calls[i]);
        check_draws(&parent);
    }
#        ifdef HYDRO_CUSTOM_RANDOM
    run_in_child(check_without_entropy, FIRST_DRAW);
    check_draws(&parent);
#        endif
}
#    endif
#endif

#if !HYDRO_INTERNAL_STRICT_C99 && !defined(HYDRO_TEST_HOOKS) && !defined(HYDRO_NO_PLATFORM_TRNG)
static void
test_fork(void)
{
    uint8_t out[32], child_out[32];
    int     fds[2];
    pid_t   child;

    CHECK(hydro_init() == 0 && pipe(fds) == 0);
    child = fork();
    if (child == 0) {
        hydro_random_buf(out, sizeof out);
        _exit(write(fds[1], out, sizeof out) == (ssize_t) sizeof out ? 0 : 1);
    }
    CHECK(read(fds[0], child_out, sizeof child_out) == (ssize_t) sizeof child_out);
    CHECK(waitpid(child, NULL, 0) == child);
    close(fds[0]);
    close(fds[1]);
    hydro_random_buf(out, sizeof out);
    CHECK(memcmp(out, child_out, sizeof out) != 0);
}
#endif

#ifdef HYDRO_TEST_HOOKS
/* The first width is a single state at once, that the other ones are compared with. */
static void
check_simd_widths(const uint8_t *m, size_t len)
{
    const int     max = hydro_internal_test_max_ways;
    uint8_t      *c[2], *out[2];
    uint8_t       hash[2][32];
    hydro_session session;
    int           ways;
    int           k;

    for (k = 0; k < 2; k++) {
        c[k]   = new_buffer(len + TAGBYTES);
        out[k] = new_buffer(len);
    }
    for (ways = 1; ways <= 8; ways *= 2) {
        set_context("len=%zu ways=%d", len, ways);
        hydro_internal_test_max_ways = ways;
        k                            = ways > 1 ? 1 : 0;
        start_session(&session);
        CHECK(hydro_session_encrypt(&session, c[k], len + TAGBYTES, m, len, m, len) == 0);
        CHECK(hydro_session_squeeze(&session, out[k], len) == 0);
        CHECK(hydro_hash_hash(hash[k], sizeof hash[k], m, len, ctx, NULL) == 0);
        CHECK(guards_ok(c[k], len + TAGBYTES) && guards_ok(out[k], len));
        CHECK(memcmp(c[0], c[k], len + TAGBYTES) == 0);
        CHECK(memcmp(out[0], out[k], len) == 0);
        CHECK(memcmp(hash[0], hash[k], sizeof hash[k]) == 0);
    }
    hydro_internal_test_max_ways = max;
    for (k = 0; k < 2; k++) {
        free_buffer(c[k]);
        free_buffer(out[k]);
    }
}

static void
test_simd_widths(void)
{
    const size_t max_len = 19 * 8192;
    uint8_t     *m       = new_buffer(max_len);
    size_t       n, i;

    fill(m, max_len);
    for (n = 1; n < 19; n++) {
        for (i = 0; i < 3; i++) {
            check_simd_widths(m, n * 128 - 1 + i);
            check_simd_widths(m, n * 8192 - 1 + i);
        }
    }
    free_buffer(m);
}
#endif

static void
test_bin2hex(void)
{
    uint8_t bin[256];
    char    hex[2 * sizeof bin + 2];
    char    expected[2 * sizeof bin + 1];
    size_t  len;
    size_t  i;

    for (i = 0; i < sizeof bin; i++) {
        bin[i] = (uint8_t) i;
        snprintf(&expected[2 * i], 3, "%02x", (unsigned int) i);
    }
    for (len = 0; len <= sizeof bin; len++) {
        set_context("bin_len=%zu", len);
        memset(hex, FILLER, sizeof hex);
        CHECK(hydro_bin2hex(hex, 2 * len + 1, len > 0 ? bin : NULL, len) == hex);
        CHECK(memcmp(hex, expected, 2 * len) == 0 && hex[2 * len] == 0);
        CHECK(is_filled(&hex[2 * len + 1], FILLER, sizeof hex - 2 * len - 1));
    }
    watch_output(hex, sizeof hex);
    CHECK_ABORTS(BAD_ARGUMENT, (void) hydro_bin2hex(NULL, 9, bin, 4));
    CHECK_ABORTS(BAD_ARGUMENT, (void) hydro_bin2hex(hex, 9, NULL, 4));
    CHECK_ABORTS(BAD_LENGTH, (void) hydro_bin2hex(hex, 8, bin, 4));
    CHECK_ABORTS(BAD_LENGTH, (void) hydro_bin2hex(hex, 0, bin, 0));
    len = SIZE_MAX; /* The compiler must not see that `hex` is smaller. */
    CHECK_ABORTS(BAD_LENGTH, (void) hydro_bin2hex(hex, len - 1, bin, SIZE_MAX / 2));
    CHECK_ABORTS(BAD_LENGTH, (void) hydro_bin2hex(hex, len, bin, SIZE_MAX / 2 + 1));
}

/* `count` is how many bytes were written, even if something is wrong after them. */
static int
naive_hex2bin(uint8_t *bin, size_t bin_maxlen, const char *hex, size_t hex_len, const char *ignore,
              bool whole, size_t *end, size_t *count)
{
    char   digits[3] = { 0 };
    size_t pos       = 0;

    *count = 0;
    while (pos < hex_len) {
        if (!isxdigit((unsigned char) hex[pos])) {
            if (ignore == NULL || hex[pos] == 0 || strchr(ignore, hex[pos]) == NULL) {
                break;
            }
            pos++;
            continue;
        }
        if (pos + 1 == hex_len || !isxdigit((unsigned char) hex[pos + 1]) || *count == bin_maxlen) {
            return -1;
        }
        memcpy(digits, &hex[pos], 2);
        bin[(*count)++] = (uint8_t) strtoul(digits, NULL, 16);
        pos += 2;
    }
    *end = pos;

    return whole && pos < hex_len ? -1 : (int) *count;
}

static void
check_hex2bin(const char *hex, size_t hex_len, size_t bin_maxlen, const char *ignore)
{
    uint8_t     bin[64], expected[64];
    const char *stop;
    size_t      end, count;
    int         whole;
    int         ret;

    for (whole = 0; whole < 2; whole++) {
        memset(bin, FILLER, sizeof bin);
        memset(expected, FILLER, sizeof expected);
        ret = naive_hex2bin(expected, bin_maxlen, hex, hex_len, ignore, whole, &end, &count);
        if (ret < 0) {
            memset(expected, 0, count);
        }
        stop = "unset";
        CHECK(hydro_hex2bin(bin, bin_maxlen, hex, hex_len, ignore, whole ? NULL : &stop) == ret);
        CHECK(memcmp(bin, expected, sizeof bin) == 0);
        CHECK(whole || stop == (ret < 0 ? NULL : &hex[end]));
    }
}

static void
test_hex2bin(void)
{
    static const char  alphabet[] = "0123456789abcdefABCDEF: \n/@G`g\xff";
    static const char *ignored[]  = { NULL, "", ":", ": \n", "g/\xff", ":0aF" };
    char               hex[40];
    uint8_t            bin[8];
    const char        *stop;
    size_t             len, alphabet_len;
    size_t             i, j;

    for (i = 0; i < 65536; i++) {
        hex[0] = (char) (i >> 8);
        hex[1] = (char) (i & 0xff);
        set_context("hex=%04x", (unsigned int) i);
        check_hex2bin(hex, 2, 1, NULL);
    }
    for (i = 0; i < 100000; i++) {
        len          = prng_below(sizeof hex + 1);
        alphabet_len = i % 4 == 0 ? sizeof alphabet : i % 4 == 1 ? 25 : 22;
        for (j = 0; j < len; j++) {
            hex[j] = alphabet[prng_below(alphabet_len)];
        }
        for (j = 2; i % 2 == 1 && j < len; j += 3) {
            hex[j] = ':';
        }
        set_context("i=%zu len=%zu", i, len);
        check_hex2bin(hex, len, prng_below(4) == 0 ? prng_below(20) : 20 + prng_below(20),
                      ignored[prng_below(COUNT(ignored))]);
    }

    set_context("empty buffers");
    stop = "unset";
    CHECK(hydro_hex2bin(bin, sizeof bin, NULL, 0, NULL, &stop) == 0 && stop == NULL);
    CHECK(hydro_hex2bin(NULL, 0, NULL, 0, NULL, NULL) == 0);
    CHECK(hydro_hex2bin(NULL, 0, "::", 2, ":", NULL) == 0);
    CHECK(hydro_hex2bin(NULL, 0, "00", 2, NULL, NULL) == -1);

    stop = hex;
    watch_output(bin, sizeof bin);
    watch(&stop, sizeof stop);
    CHECK_MISUSE(BAD_ARGUMENT, hydro_hex2bin(NULL, 1, "00", 2, NULL, &stop));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_hex2bin(bin, sizeof bin, NULL, 2, NULL, &stop));
}

static void
test_pad(void)
{
    uint8_t buf[200], original[200];
    size_t  blocksize, len, padded_len;

    fill(original, sizeof original);
    for (blocksize = 1; blocksize <= 40; blocksize++) {
        for (len = 0; len <= 100; len++) {
            set_context("blocksize=%zu len=%zu", blocksize, len);
            padded_len = (len / blocksize + 1) * blocksize;
            memcpy(buf, original, sizeof buf);
            watch(buf, sizeof buf);
            CHECK_MISUSE(BAD_LENGTH, hydro_pad(buf, len, blocksize, padded_len - 1));
            if (len > 0) {
                CHECK_MISUSE(BAD_LENGTH, hydro_pad(buf, len, blocksize, len - 1));
            }
            expect_zeros(&buf[len], padded_len - len);
            *expected_memory(&buf[len], 1) = 0x80;
            CHECK_RETURNS((int) padded_len, hydro_pad(buf, len, blocksize, padded_len));
            unwatch();
            CHECK(hydro_pad(buf, len, blocksize, sizeof buf) == (int) padded_len);
            CHECK(hydro_unpad(buf, padded_len, blocksize) == (int) len);
        }
    }
    set_context("arguments");
    watch_output(buf, sizeof buf);
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pad(NULL, 0, 16, 16));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_pad(buf, 0, 0, 16));
    CHECK_MISUSE(BAD_LENGTH, hydro_pad(buf, 0, SIZE_MAX, SIZE_MAX));
    CHECK_MISUSE(BAD_LENGTH, hydro_pad(buf, 0, (size_t) INT_MAX + 1, SIZE_MAX));
    CHECK_MISUSE(BAD_LENGTH, hydro_pad(buf, INT_MAX, 1, SIZE_MAX));
    CHECK_MISUSE(BAD_LENGTH, hydro_pad(buf, SIZE_MAX, 16, SIZE_MAX));
}

static void
test_unpad(void)
{
    static const uint8_t values[] = { 0, 0, 0, 0x80, 0x80, 0x01, 0x81, 0x7f, 0xff };
    uint8_t              buf[160];
    size_t               blocksize, len, pos;
    size_t               i;

    for (i = 0; i < 100000; i++) {
        blocksize = 1 + prng_below(40);
        len       = blocksize * (1 + prng_below(sizeof buf / blocksize));
        memset(buf, 0, sizeof buf);
        if (prng_below(10) > 0) {
            buf[len - 1 - prng_below(len)] = values[prng_below(COUNT(values))];
            buf[len - 1 - prng_below(len)] = values[prng_below(COUNT(values))];
        }
        set_context("i=%zu blocksize=%zu len=%zu", i, blocksize, len);
        for (pos = len; pos > len - blocksize && buf[pos - 1] == 0; pos--) {
        }
        CHECK(hydro_unpad(buf, len, blocksize) ==
              (pos > len - blocksize && buf[pos - 1] == 0x80 ? (int) pos - 1 : -1));
    }
    set_context("arguments");
    CHECK_MISUSE(BAD_ARGUMENT, hydro_unpad(NULL, 16, 16));
    CHECK_MISUSE(BAD_ARGUMENT, hydro_unpad(buf, 16, 0));
    CHECK_REFUSED(hydro_unpad(buf, 0, 16));
    CHECK_REFUSED(hydro_unpad(buf, 15, 16));
    CHECK_REFUSED(hydro_unpad(buf, 17, 16));
    CHECK_REFUSED(hydro_unpad(buf, (size_t) INT_MAX + 1, 1));
}

static void
test_equal(void)
{
    uint8_t a[40], b[40];
    size_t  len, offset;
    size_t  i;

    for (i = 0; i < 65536; i++) {
        set_context("%04x", (unsigned int) i);
        a[0] = (uint8_t) (i >> 8);
        b[0] = (uint8_t) i;
        CHECK(hydro_equal(a, b, 1) == (a[0] == b[0]));
    }
    fill(a, sizeof a);
    memcpy(b, a, sizeof b);
    CHECK(hydro_equal(a, b, sizeof a));
    for (offset = 0; offset < sizeof a; offset++) {
        b[offset] ^= 1;
        for (len = 0; len <= sizeof a; len++) {
            set_context("offset=%zu len=%zu", offset, len);
            CHECK(hydro_equal(a, b, len) == (len <= offset));
        }
        b[offset] ^= 1;
    }
    b[0] ^= 1;
    b[sizeof b - 1] ^= 1;
    CHECK(!hydro_equal(a, b, sizeof a));
    set_context("arguments");
    CHECK(!hydro_equal(a, a, sizeof a) && !hydro_equal(NULL, NULL, 0) && hydro_equal(a, NULL, 0));
    CHECK_ABORTS(BAD_ARGUMENT, sink = hydro_equal(NULL, b, 1));
    CHECK_ABORTS(BAD_ARGUMENT, sink = hydro_equal(a, NULL, 1));
}

static void
test_memzero(void)
{
    uint8_t *buf;
    size_t   len;

    for (len = 0; len < 100; len++) {
        set_context("len=%zu", len);
        buf = new_buffer(len);
        hydro_memzero(buf, len);
        CHECK(is_filled(buf, 0, len) && guards_ok(buf, len));
        free_buffer(buf);
    }
    hydro_memzero(NULL, 0);
    CHECK_ABORTS(BAD_ARGUMENT, hydro_memzero(NULL, 1));
}

typedef struct test_case {
    const char *name;
    void (*run)(void);
} test_case;

static const test_case tests[] = {
    { "keys", test_keys },
    { "session_init", test_session_init },
    { "session_open", test_session_open },
    { "messages", test_messages },
    { "message_misuse", test_message_misuse },
    { "session_states", test_session_states },
    { "squeeze", test_squeeze },
    { "split", test_split },
    { "admission", test_admission },
    { "windows", test_windows },
    { "replay_misuse", test_replay_misuse },
    { "replay_model", test_replay_model },
    { "secretbox", test_secretbox },
    { "secretbox_misuse", test_secretbox_misuse },
    { "hash_updates", test_hash_updates },
    { "hash_misuse", test_hash_misuse },
    { "kdf", test_kdf },
    { "pwhash_deterministic", test_pwhash_deterministic },
    { "pwhash_records", test_pwhash_records },
    { "pwhash_create", test_pwhash_create },
    { "pwhash_misuse", test_pwhash_misuse },
    { "pwhash_inspect", test_pwhash_inspect },
    { "pwhash_updates", test_pwhash_updates },
    { "random", test_random },
#ifdef REPRODUCIBLE_DRBG
    { "drbg", test_drbg },
    { "drbg_first_call", test_drbg_first_call },
    { "drbg_counter", test_drbg_counter },
#    ifdef HYDRO_CUSTOM_RANDOM
    { "drbg_failures", test_drbg_failures },
#    endif
#    if !HYDRO_INTERNAL_STRICT_C99
    { "drbg_fork", test_drbg_fork },
#    endif
#endif
#if !HYDRO_INTERNAL_STRICT_C99 && !defined(HYDRO_TEST_HOOKS) && !defined(HYDRO_NO_PLATFORM_TRNG)
    { "fork", test_fork },
#endif
#ifdef HYDRO_TEST_HOOKS
    { "simd_widths", test_simd_widths },
#endif
    { "bin2hex", test_bin2hex },
    { "hex2bin", test_hex2bin },
    { "pad", test_pad },
    { "unpad", test_unpad },
    { "equal", test_equal },
    { "memzero", test_memzero },
};

static void
run_test(const test_case *test)
{
    static const uint32_t key_ids[COUNT(ring)] = { 7, 9, 9, 9, HYDRO_KEY_ID_ANONYMOUS };
    uint8_t               i;

    set_context("%s", test->name);
#ifdef HYDRO_CUSTOM_ABORT
    if (setjmp(unexpected_abort) != 0) {
        report(test->name, 0, "unexpected abort");
        unwatch();
        return;
    }
#endif
    make_key(key, 1, 1);
    memcpy(bad_key, key, sizeof bad_key);
    bad_key[0] = OTHER_SUITE_ID;
    for (i = 0; i < COUNT(ring); i++) {
        make_key(ring[i], (uint8_t) (i + 2), key_ids[i]);
    }
    restart_drbg();
    test->run();
    CHECK(misuse_calls == 0);
    unwatch();
}

int
main(int argc, char *argv[])
{
    size_t i;
    int    arg;

#ifndef HYDRO_CUSTOM_ABORT
    signal(SIGABRT, on_abort);
#endif
    for (i = 0; argc == 1 && i < COUNT(tests); i++) {
        run_test(&tests[i]);
    }
    for (arg = 1; arg < argc; arg++) {
        for (i = 0; i < COUNT(tests) && strcmp(argv[arg], tests[i].name) != 0; i++) {
        }
        if (i == COUNT(tests)) {
            fprintf(stderr, "No test is called %s in this build\n", argv[arg]);
            return 1;
        }
        run_test(&tests[i]);
    }
    if (failures > 0) {
        fprintf(stderr, "test_api: %u failed\n", failures);
        return 1;
    }
    printf("test_api: all good\n");

    return 0;
}

/*
 * How the functions behave with good and bad arguments, and what they leave in memory.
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

#define GUARDBYTES 17 /* Odd, so that nothing is aligned */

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

/* Aborts are caught with longjmp() if the library lets us do it, and in a child process if not. */
#ifdef HYDRO_CUSTOM_ABORT
static jmp_buf expected_abort;
static jmp_buf unexpected_abort;
static bool    is_abort_expected;

void
hydro_custom_abort(void)
{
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
    { "equal", test_equal },
    { "memzero", test_memzero },
};

static void
run_test(const test_case *test)
{
    set_context("%s", test->name);
#ifdef HYDRO_CUSTOM_ABORT
    if (setjmp(unexpected_abort) != 0) {
        report(test->name, 0, "unexpected abort");
        unwatch();
        return;
    }
#endif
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

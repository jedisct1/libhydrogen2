/* What test_api.c and test_pq.c use to check what a call changes in memory. */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COUNT(ARRAY) (sizeof(ARRAY) / sizeof *(ARRAY))

#define FILLER 0xa5

#define OTHER_SUITE_ID (HYDRO_SUITE_ID % 4 + 1) /* a suite that exists, with another tag length */

static int misuse_calls;
static int misuse_code;

#ifdef HYDRO_DEBUG_MISUSE
void
hydro_debug_misuse(hydro_misuse code)
{
    misuse_calls++;
    misuse_code = (int) code;
}
#endif

static void *
allocate(size_t len)
{
    void *mem = malloc(len > 0 ? len : 1);

    if (mem == NULL) {
        perror("malloc");
        exit(1);
    }
    return mem;
}

static bool
is_filled(const void *mem, uint8_t c, size_t len)
{
    const uint8_t *bytes = mem;
    size_t         i;

    for (i = 0; i < len; i++) {
        if (bytes[i] != c) {
            return false;
        }
    }
    return true;
}

/*
 * Memory that the next call must not change, unless expected_memory() says what it becomes.
 * restore_watched() puts back the initial content.
 */
typedef struct watched {
    uint8_t *mem;
    uint8_t *before;
    uint8_t *expected;
    size_t   len;
} watched;

static watched watched_memory[8];
static size_t  watched_count;

static void
watch(void *mem, size_t len)
{
    watched *w = &watched_memory[watched_count];

    if (watched_count == COUNT(watched_memory)) {
        fprintf(stderr, "Too many calls to watch()\n");
        exit(1);
    }
    watched_count++;
    w->mem      = mem;
    w->before   = allocate(len);
    w->expected = allocate(len);
    w->len      = len;
    memcpy(w->before, mem, len);
    memcpy(w->expected, mem, len);
}

static void
unwatch(void)
{
    while (watched_count > 0) {
        watched_count--;
        free(watched_memory[watched_count].before);
        free(watched_memory[watched_count].expected);
    }
}

static uint8_t *
expected_memory(const void *mem, size_t len)
{
    size_t i;

    for (i = 0; i < watched_count; i++) {
        const watched  *w      = &watched_memory[i];
        const uintptr_t offset = (uintptr_t) mem - (uintptr_t) w->mem;

        if (offset <= w->len && len <= w->len - offset) {
            return &w->expected[offset];
        }
    }
    fprintf(stderr, "expected_memory() needs watch()\n");
    exit(1);
}

static void
expect_zeros(const void *mem, size_t len)
{
    memset(expected_memory(mem, len), 0, len);
}

static bool
restore_watched(void)
{
    bool   ok = true;
    size_t i;

    for (i = 0; i < watched_count; i++) {
        watched *w = &watched_memory[i];

        ok = memcmp(w->mem, w->expected, w->len) == 0 && ok;
        memcpy(w->mem, w->before, w->len);
        memcpy(w->expected, w->before, w->len);
    }
    return ok;
}

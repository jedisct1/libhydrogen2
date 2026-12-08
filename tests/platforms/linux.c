/* The Linux entropy source, with getrandom(), and when it has to read devices instead. */

#define _DEFAULT_SOURCE 1

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static bool  has_getrandom;
static int   open_errno; /* what open("/dev/random") fails with, or 0 */
static short poll_events;

static long
fake_syscall(long number, size_t len)
{
    if (has_getrandom && number == SYS_getrandom && len == 32) {
        return 32;
    }
    errno = EPERM;
    return -1;
}

static int
fake_open(const char *path, int flags)
{
    static int calls;

    if (++calls % 3 != 0) {
        errno = EINTR;
        return -1;
    }
    if (open_errno != 0 && strcmp(path, "/dev/random") == 0) {
        errno = open_errno;
        return -1;
    }
    return open(path, flags);
}

static int
fake_poll(struct pollfd *pfd)
{
    pfd->revents = poll_events;
    return 1;
}

#define syscall(number, buf, len, flags) fake_syscall(number, len)
#define open(path, flags)                fake_open(path, flags)
#define poll(pfd, count, timeout)        fake_poll(pfd)
#include "hydrogen.c"

#if !HYDRO_INTERNAL_RNG_AUTO_RESEED
#    error "The system can always give more entropy"
#endif

int
main(void)
{
    static const struct {
        const char *what;
        bool        has_getrandom;
        int         open_errno;
        short       poll_events;
        int         expected;
    } cases[] = {
        { "getrandom()", true, ENOENT, POLLIN, 0 },
        { "interrupted", false, 0, POLLIN, 0 },
        { "no /dev/random", false, ENOENT, POLLIN, -1 },
        { "error on /dev/random", false, 0, POLLERR, -1 },
    };
    uint8_t seed[32];
    size_t  i;
    int     failed = 0;

    for (i = 0; i < sizeof cases / sizeof *cases; i++) {
        has_getrandom = cases[i].has_getrandom;
        open_errno    = cases[i].open_errno;
        poll_events   = cases[i].poll_events;
        if (hydro_internal_entropy(seed) != cases[i].expected) {
            printf("wrong result: %s\n", cases[i].what);
            failed = 1;
        }
    }
    return failed;
}

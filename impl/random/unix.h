#define HYDRO_INTERNAL_RNG_AUTO_RESEED 1

#include <errno.h>
#include <fcntl.h>
#include <poll.h>

/* getentropy() needs macOS 10.12, OpenBSD 5.6 or FreeBSD 12. */
#if defined(__OpenBSD__) || (defined(__FreeBSD__) && __FreeBSD__ >= 12)
#    define HYDRO_INTERNAL_HAS_GETENTROPY 1
#elif defined(__ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__) && \
    __ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__ >= 101200
#    define HYDRO_INTERNAL_HAS_GETENTROPY 1
#    include <sys/random.h>
#elif defined(__linux__)
#    include <sys/syscall.h>
#endif

#ifndef O_CLOEXEC
#    define O_CLOEXEC 0
#endif

#ifndef HYDRO_INTERNAL_HAS_GETENTROPY
#    ifdef __linux__
/* /dev/urandom doesn't wait until there is enough entropy, but /dev/random does. */
static int
hydro_internal_wait_for_dev_random(void)
{
    struct pollfd pfd;
    int           ret;

    do {
        pfd.fd = open("/dev/random", O_RDONLY | O_CLOEXEC);
    } while (pfd.fd == -1 && errno == EINTR);
    if (pfd.fd == -1) {
        return -1;
    }
    pfd.events  = POLLIN;
    pfd.revents = 0;
    do {
        __unsafe
        {
            ret = poll(&pfd, 1, -1);
        }
    } while (ret < 0 && (errno == EINTR || errno == EAGAIN));
    (void) close(pfd.fd);

    return ret == 1 && (pfd.revents & POLLIN) != 0 ? 0 : -1;
}
#    endif

static int
hydro_internal_read_dev_urandom(uint8_t seed[32])
{
    size_t  pos = 0;
    ssize_t n;
    int     fd;

#    ifdef __linux__
    if (hydro_internal_wait_for_dev_random() != 0) {
        return -1;
    }
#    endif
    do {
        fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    } while (fd == -1 && errno == EINTR);
    if (fd == -1) {
        return -1;
    }
    while (pos < 32) {
        n = read(fd, &seed[pos], 32 - pos);
        if (n > 0) {
            pos += (size_t) n;
        } else if (n == 0 || (errno != EINTR && errno != EAGAIN)) {
            break;
        }
    }
    (void) close(fd);

    return pos == 32 ? 0 : -1;
}
#endif

__unsafe static int
hydro_internal_entropy(uint8_t seed[32])
{
#ifdef HYDRO_INTERNAL_HAS_GETENTROPY
    return getentropy(seed, 32);
#else
#    if defined(__linux__) && defined(SYS_getrandom)
    long n;

    do {
        n = syscall(SYS_getrandom, seed, (size_t) 32, 0U);
    } while (n == -1 && errno == EINTR);
    if (n == 32) {
        return 0;
    }
#    endif
    return hydro_internal_read_dev_urandom(seed);
#endif
}

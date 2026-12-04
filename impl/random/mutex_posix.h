#include <pthread.h>

__unsafe static pthread_mutex_t hydro_internal_rng_mutex = PTHREAD_MUTEX_INITIALIZER;

#if !defined(__ANDROID__)
__unsafe static int hydro_internal_rng_cancel_state; /* Protected by the lock */
#endif

/* If a thread was cancelled in open(), read() or close(), nobody would release the lock. */
__unsafe static void
hydro_internal_rng_lock(void)
{
#if defined(__ANDROID__)
    if (pthread_mutex_lock(&hydro_internal_rng_mutex) != 0) {
        hydro_internal_abort();
    }
#else
    int cancel_state;

    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancel_state) != 0 ||
        pthread_mutex_lock(&hydro_internal_rng_mutex) != 0) {
        hydro_internal_abort();
    }
    hydro_internal_rng_cancel_state = cancel_state;
#endif
}

__unsafe static void
hydro_internal_rng_unlock(void)
{
#if defined(__ANDROID__)
    (void) pthread_mutex_unlock(&hydro_internal_rng_mutex);
#else
    const int cancel_state = hydro_internal_rng_cancel_state;
    int       disabled;

    (void) pthread_mutex_unlock(&hydro_internal_rng_mutex);
    (void) pthread_setcancelstate(cancel_state, &disabled);
#endif
}

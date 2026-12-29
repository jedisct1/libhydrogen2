#include <pico/mutex.h>

/* The SDK initializes this before main(). It works across cores, but not in interrupt handlers. */
__unsafe auto_init_mutex(hydro_internal_rng_mutex);

__unsafe static void
hydro_internal_rng_lock(void)
{
    mutex_enter_blocking(&hydro_internal_rng_mutex);
}

__unsafe static void
hydro_internal_rng_unlock(void)
{
    mutex_exit(&hydro_internal_rng_mutex);
}

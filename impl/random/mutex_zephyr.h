#include <zephyr/kernel.h>

__unsafe static K_MUTEX_DEFINE(hydro_internal_rng_mutex);

__unsafe static void
hydro_internal_rng_lock(void)
{
    if (k_mutex_lock(&hydro_internal_rng_mutex, K_FOREVER) != 0) {
        hydro_internal_abort();
    }
}

__unsafe static void
hydro_internal_rng_unlock(void)
{
    (void) k_mutex_unlock(&hydro_internal_rng_mutex);
}

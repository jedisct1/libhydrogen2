#include <mutex.h>

__unsafe static mutex_t hydro_internal_rng_mutex = MUTEX_INIT;

__unsafe static void
hydro_internal_rng_lock(void)
{
    mutex_lock(&hydro_internal_rng_mutex);
}

__unsafe static void
hydro_internal_rng_unlock(void)
{
    mutex_unlock(&hydro_internal_rng_mutex);
}

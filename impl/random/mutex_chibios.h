#include <ch.h>

__unsafe static MUTEX_DECL(hydro_internal_rng_mutex);

__unsafe static void
hydro_internal_rng_lock(void)
{
    chMtxLock(&hydro_internal_rng_mutex);
}

__unsafe static void
hydro_internal_rng_unlock(void)
{
    chMtxUnlock(&hydro_internal_rng_mutex);
}

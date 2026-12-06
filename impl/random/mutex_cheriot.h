#include <locks.h>

__unsafe static struct FlagLockState hydro_internal_rng_mutex;

__unsafe static void
hydro_internal_rng_lock(void)
{
    flaglock_priority_inheriting_lock(&hydro_internal_rng_mutex);
}

__unsafe static void
hydro_internal_rng_unlock(void)
{
    flaglock_unlock(&hydro_internal_rng_mutex);
}

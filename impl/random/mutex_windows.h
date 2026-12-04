#include <windows.h>

__unsafe static SRWLOCK hydro_internal_rng_mutex = SRWLOCK_INIT;

__unsafe static void
hydro_internal_rng_lock(void)
{
    AcquireSRWLockExclusive(&hydro_internal_rng_mutex);
}

__unsafe static void
hydro_internal_rng_unlock(void)
{
    ReleaseSRWLockExclusive(&hydro_internal_rng_mutex);
}

#include <windows.h>

static SRWLOCK hydro_internal_rng_mutex = SRWLOCK_INIT;

static void
hydro_internal_rng_lock(void)
{
    AcquireSRWLockExclusive(&hydro_internal_rng_mutex);
}

static void
hydro_internal_rng_unlock(void)
{
    ReleaseSRWLockExclusive(&hydro_internal_rng_mutex);
}

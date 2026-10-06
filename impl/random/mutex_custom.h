static void
hydro_internal_rng_lock(void)
{
    hydro_random_custom_lock();
}

static void
hydro_internal_rng_unlock(void)
{
    hydro_random_custom_unlock();
}

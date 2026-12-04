static void
hydro_internal_rng_lock(void)
{
    __unsafe
    {
        hydro_random_custom_lock();
    }
}

static void
hydro_internal_rng_unlock(void)
{
    __unsafe
    {
        hydro_random_custom_unlock();
    }
}

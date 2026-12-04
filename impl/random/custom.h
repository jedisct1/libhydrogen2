__unsafe static int
hydro_internal_entropy(uint8_t seed[32])
{
    return hydro_random_custom_fill(seed) == 0 ? 0 : -1;
}

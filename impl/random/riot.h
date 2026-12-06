#ifndef MODULE_PERIPH_HWRNG
#    error "Add periph_hwrng to FEATURES_REQUIRED, or build with -DHYDRO_CUSTOM_RANDOM"
#endif
#include <periph/hwrng.h>

/* Don't use random_bytes(): RIOT seeds it with 32 bits, or with a constant. */
__unsafe static int
hydro_internal_entropy(uint8_t seed[32])
{
    hwrng_read(seed, 32);

    return 0;
}

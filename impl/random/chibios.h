#include <hal.h>

#if !HAL_USE_TRNG
#    error "Set HAL_USE_TRNG to TRUE in halconf.h, or build with -DHYDRO_CUSTOM_RANDOM"
#endif

__unsafe static int
hydro_internal_entropy(uint8_t seed[32])
{
    /* trngStart() returns nothing before ChibiOS 21.11. */
    (void) trngStart(&TRNGD1, NULL);
    if (TRNGD1.state != TRNG_READY) {
        return -1;
    }
    return trngGenerate(&TRNGD1, 32, seed) ? -1 : 0;
}

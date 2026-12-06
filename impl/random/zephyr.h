#include <zephyr/random/random.h>

__unsafe static int
hydro_internal_entropy(uint8_t seed[32])
{
    return sys_csrand_get(seed, 32) == 0 ? 0 : -1;
}

#include <randombytes.h>

/* The simulators and the FPGA boards of the SDK don't have a secure entropy source. */
__unsafe static int
hydro_internal_entropy(uint8_t seed[32])
{
    return randombytes(seed, 32) == 0 ? 0 : -1;
}

#include <nrf_soc.h>

/* The SoftDevice has to be enabled, because it owns the generator. */
__unsafe static int
hydro_internal_entropy(uint8_t seed[32])
{
    uint32_t timeout = 0x100000U;
    uint32_t err;
    int      i;

    for (i = 0; i < 32; i++) {
        do {
            err = sd_rand_application_vector_get(&seed[i], 1);
        } while (err == NRF_ERROR_SOC_RAND_NOT_ENOUGH_VALUES && timeout-- > 0U);
        if (err != NRF_SUCCESS) {
            return -1;
        }
    }
    return 0;
}

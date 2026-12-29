#ifndef LIB_PICO_RAND
#    error "Add pico_rand to target_link_libraries()"
#endif
#include <pico/rand.h>

/*
 * get_rand_64() only adds very little entropy, so it has to be called many times.
 * This takes at least 10 ms on the RP2040.
 */
#define HYDRO_INTERNAL_PICO_READS 1024

static int
hydro_internal_entropy(uint8_t seed[32])
{
    uint64_t st[25];
    uint8_t  block[64] = { 0 };
    int      i;

    hydro_internal_duplex_init(st, block, 0);
    for (i = 0; i < HYDRO_INTERNAL_PICO_READS; i++) {
        __unsafe
        {
            hydro_internal_store64_le(&block[8 * (i % 8)], get_rand_64());
        }
        if (i % 8 == 7) {
            hydro_internal_absorb_chunk(st, block, sizeof block, HYDRO_INTERNAL_TRAILER_AD_ONLY);
        }
    }
    hydro_internal_deck_squeeze_final(st, seed, 32);
    hydro_internal_wipe(block, sizeof block);

    return 0;
}

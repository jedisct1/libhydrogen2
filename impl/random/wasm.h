#define HYDRO_INTERNAL_RNG_AUTO_RESEED 1

/* From the C library or the application. It must stop the program if there is no entropy. */
void arc4random_buf(void *buf, size_t size);

__unsafe static int
hydro_internal_entropy(uint8_t seed[32])
{
    arc4random_buf(seed, 32);

    return 0;
}

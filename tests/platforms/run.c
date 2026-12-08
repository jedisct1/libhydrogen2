/* Checks that the entropy source of the platform works. */

#include <string.h>

#include "hydrogen.h"

int
main(void)
{
    uint8_t a[32] = { 0 };
    uint8_t b[32] = { 0 };

    if (hydro_init() != 0) {
        return 1;
    }
    hydro_random_buf(a, sizeof a);
    hydro_random_reseed();
    hydro_random_buf(b, sizeof b);

    return memcmp(a, b, sizeof a) == 0;
}

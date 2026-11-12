/* Checks what the public API doesn't give access to: the arithmetic of ML-KEM, and key IDs that would be 0. */

#define HYDRO_TEST_HOOKS
#include "../hydrogen.c"

#include "check.h"

static void
test_arithmetic(void)
{
    const uint32_t q = HYDRO_INTERNAL_MLKEM_Q;
    uint32_t       x, r;
    int            d;

    for (x = 0; x < 65536; x++) {
        CHECK_AT(hydro_internal_mlkem_reduce(x) == x % q, x);
    }
    for (x = 0; x < q; x++) {
        CHECK_AT(hydro_internal_mlkem_compress10(x) == ((x * 1024 + q / 2) / q) % 1024, x);
        for (d = 1; d <= 4; d++) {
            CHECK_AT(hydro_internal_mlkem_compress(x, d) ==
                         (((x << d) + q / 2) / q) % (1U << d),
                     x);
        }
    }
    for (x = 0; x < q * 65536U && failures == 0; x++) {
        r = hydro_internal_mlkem_mont(x);
        CHECK_AT(r < 2 * q && (r * 65536U) % q == x % q, x);
    }
}

/*
 * Inputs can be a bit more than q, and that has to give the same thing as reduced ones.
 * Subtractions are the closest to an overflow when only one of their operands is large.
 */
static void
test_bounds(void (*transform)(uint16_t p[HYDRO_INTERNAL_MLKEM_N]))
{
    const uint32_t q = HYDRO_INTERNAL_MLKEM_Q;
    uint16_t       small[HYDRO_INTERNAL_MLKEM_N];
    uint16_t       large[HYDRO_INTERNAL_MLKEM_N];
    uint32_t       x = 1;
    int            round, i;

    for (round = 0; round < 1000; round++) {
        for (i = 0; i < HYDRO_INTERNAL_MLKEM_N; i++) {
            x        = x * 1103515245U + 12345U;
            small[i] = (uint16_t) ((x >> 16) % 10);
            large[i] = (uint16_t) (small[i] + ((i >> round % 9) % 2 == 0 ? q : 0));
        }
        transform(small);
        transform(large);
        for (i = 0; i < HYDRO_INTERNAL_MLKEM_N; i++) {
            CHECK_AT(small[i] % q == large[i] % q && large[i] < 2 * q, i);
        }
    }
}

static void
test_key_ids(void)
{
    static const uint8_t zero[4] = { 0 }, one[4] = { 1 }, other[4] = { 4, 3, 2, 1 };

    CHECK(hydro_internal_nonzero_key_id(zero) == 1);
    CHECK(hydro_internal_nonzero_key_id(one) == 1);
    CHECK(hydro_internal_nonzero_key_id(other) == 0x01020304);
}

int
main(void)
{
    test_key_ids();
    test_arithmetic();
    test_bounds(hydro_internal_mlkem_ntt);
    test_bounds(hydro_internal_mlkem_invntt);

    return report("test_internal");
}

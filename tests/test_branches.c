/*
 * Runs an operation with secrets that depend on a seed. Everything else is always the same.
 * tests/branches.sh checks that the seed doesn't change what code is executed.
 *
 * Usage: test_branches OPERATION SEED
 */

#define HYDRO_NO_PLATFORM_TRNG
#include "../hydrogen.c"

/* There is no C library for the Cortex-M0, but qemu can still run this as a Linux program. */
#ifdef __ARM_ARCH_6M__
__asm__(".syntax unified\n"
        ".globl _start\n"
        ".thumb_func\n"
        "_start:\n"
        "ldr r0, [sp]\n"
        "add r1, sp, #4\n"
        "bl main\n"
        "movs r7, #1\n"
        "svc 0\n");

void
hydro_custom_abort(void)
{
    for (;;) {
    }
}
#endif

static uint8_t      secret[1024], public[1024], out[2048];
static volatile int sink; /* So that the compiler can't skip what is not used */

static void
fill(uint8_t *buf, size_t len, uint32_t x)
{
    size_t i;

    for (i = 0; i < len; i++) {
        x      = x * 1664525U + 1013904223U;
        buf[i] = (uint8_t) (x >> 24);
    }
}

static int
test_session(void)
{
    hydro_session session;
    int           ret;

    secret[0] = HYDRO_SUITE_ID;
    ret       = hydro_session_init_with_nonce(&session, "branches", secret, "nonce", 5);
    ret |= hydro_session_encrypt_at(&session, out, sizeof out, secret, 300, 1, public, 20);
    ret |= hydro_session_decrypt_at(&session, out, sizeof out, out, 300 + HYDRO_TAGBYTES, 1,
                                    public, 20);

    return ret;
}

static int
test_utils(int seed)
{
    char hex[2 * 64 + 1];
    int  ret;

    /* The first seed compares two equal strings. */
    hydro_internal_memcpy(&secret[64], secret, 64);
    secret[64 + 20 * seed] ^= (uint8_t) (seed - 1);
    sink = hydro_equal(secret, &secret[64], 64);
    hydro_bin2hex(hex, sizeof hex, secret, 64);
    ret = hydro_hex2bin(out, 64, hex, 128, NULL, NULL) != 64;
    ret |= hydro_pad(secret, (size_t) (16 + seed), 16, 64) != 32;
    sink = hydro_unpad(secret, 32, 16);

    return ret;
}

static int
test_kem(int seed)
{
    uint8_t ek[HYDRO_INTERNAL_MLKEM_EKBYTES];
    uint8_t ss[HYDRO_INTERNAL_MLKEM_SSBYTES];

    hydro_internal_mlkem_keygen(ek, public);
    hydro_internal_mlkem_encaps(out, ss, ek, secret);
    out[0] ^= (uint8_t) (seed & 1);
    hydro_internal_mlkem_decaps(ss, out, ek, public);
    sink = ss[0];

    return 0;
}

static int
test_expanded_sign(void)
{
    static uint8_t o_p1_s[HYDRO_INTERNAL_UOV_OP1SBYTES];
    size_t         i;

    for (i = 0; i + sizeof secret <= sizeof o_p1_s; i += sizeof secret) {
        hydro_internal_memcpy(&o_p1_s[i], secret, sizeof secret);
    }
    sink = (int) hydro_internal_uov_attempt_expanded(out, public, secret, o_p1_s);

    return 0;
}

int
main(int argc, char **argv)
{
    const int seed = argc == 3 ? argv[2][0] - '0' : 0;

    fill(secret, sizeof secret, (uint32_t) seed);
    fill(public, sizeof public, 100);
    switch (argc == 3 ? argv[1][0] : 0) {
    case 's':
        return test_session();
    case 'u':
        return test_utils(seed);
    case 'k':
        return test_kem(seed);
    case 'i':
        sink = (int) hydro_internal_uov_attempt(out, public, &secret[32], secret);
        return 0;
    case 'e':
        return test_expanded_sign();
    default:
        return 1;
    }
}

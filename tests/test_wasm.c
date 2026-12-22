/*
 * run() returns a digest of what the library computes, that has to be the same here and in WebAssembly.
 * The WebAssembly build has no C library, so nothing is printed there: tests/wasm.sh compares the results.
 */

#define HYDRO_TEST_HOOKS
#define HYDRO_NO_PLATFORM_TRNG
#include "../hydrogen.c"

#define CTX "wasmtest"

#ifdef HYDRO_CUSTOM_ABORT
void
hydro_custom_abort(void)
{
    __builtin_trap();
}
#endif

static hydro_hash_state digest;
static uint8_t          in[80000];
static uint8_t          out[80100];

static void
add(const void *p, size_t len, int ret)
{
    if (ret != 0 || hydro_hash_update(&digest, p, len) != 0) {
        hydro_internal_abort();
    }
}

static void
add_symmetric(void)
{
    static const size_t lens[] = { 0, 1, 129, 257, 8192, 8193, 16384, 16385, 24577, 80000 };
    uint8_t             key[HYDRO_KEYBYTES];
    size_t              i;

    hydro_keygen(key);
    for (i = 0; i < sizeof lens / sizeof lens[0]; i++) {
        add(out, 32, hydro_hash_hash(out, 32, in, lens[i], CTX, key));
        add(out, lens[i] + HYDRO_SECRETBOX_HEADERBYTES,
            hydro_secretbox_encrypt(out, sizeof out, in, lens[i], i, CTX, key));
        add(out, lens[i], hydro_secretbox_decrypt(out, sizeof out, out,
                                                  lens[i] + HYDRO_SECRETBOX_HEADERBYTES, i, CTX,
                                                  key));
    }
}

static void
add_pq(void)
{
    static hydro_kx_keypair   kp;
    static hydro_sign_keypair signer;
    static uint8_t            packet[HYDRO_KX_N_PACKET1BYTES];
    uint8_t                   csig[HYDRO_SIGN_BYTES];
    hydro_session             tx, rx;

    hydro_kx_keygen(&kp);
    add(packet, sizeof packet, hydro_kx_n_1(&tx, packet, CTX, NULL, kp.pk));
    add(out, 32, hydro_session_squeeze(&tx, out, 32));
    add(out, 0, hydro_kx_n_2(&rx, packet, sizeof packet, CTX, NULL, &kp));
    add(out, 32, hydro_session_squeeze(&rx, out, 32));
    hydro_sign_keygen(&signer);
    add(csig, sizeof csig, hydro_sign_create(csig, in, 1000, CTX, &signer.sk));
    add(csig, 1, hydro_sign_verify(csig, sizeof csig, in, 1000, CTX, signer.pk));
}

long long
run(int max_ways)
{
    static const uint8_t seed[HYDRO_SEEDBYTES] = { 1 };
    uint8_t              h[32];
    size_t               i;

    hydro_internal_test_max_ways = max_ways;
    hydro_random_inject_entropy(seed, sizeof seed);
    for (i = 0; i < sizeof in; i++) {
        in[i] = (uint8_t) (i * 7 + (i >> 8));
    }
    add(NULL, 0, hydro_hash_init(&digest, CTX, NULL));
    add_symmetric();
    add_pq();
    if (hydro_hash_final(&digest, h, sizeof h) != 0) {
        hydro_internal_abort();
    }
    return (long long) hydro_internal_load64_le(h);
}

#if __STDC_HOSTED__
#    include <stdio.h>

int
main(void)
{
    printf("%lld\n", run(1));

    return 0;
}
#endif

/*
 * Looks for branches and memory accesses that depend on secrets.
 *
 * All the secrets come from the DRBG, whose seed is marked as uninitialized memory.
 * valgrind follows it everywhere, and complains if a branch or an address depends on it.
 * mark_public() is for what an attacker can see, like HYDRO_INTERNAL_PUBLIC() in the library.
 *
 * Usage: valgrind --error-exitcode=1 test_ct WAYS
 * WAYS is how many states can be computed at once: 1, 2, or 4, because valgrind doesn't know AVX-512.
 */

#include <stdint.h>

#ifdef __wasm__
__attribute__((import_module("wasmcop"), import_name("poison"))) void
mark_secret(const void *p, uint32_t len);
__attribute__((import_module("wasmcop"), import_name("declassify"))) void
mark_public(const void *p, uint32_t len);
#    define begin(STEP) (void) 0
#else
#    include <stdio.h>
#    include <valgrind/memcheck.h>
#    define mark_secret(P, LEN) VALGRIND_MAKE_MEM_UNDEFINED(P, LEN)
#    define mark_public(P, LEN) VALGRIND_MAKE_MEM_DEFINED(P, LEN)
#    define begin(STEP)         fprintf(stderr, "%s\n", STEP)
#endif

#define HYDRO_INTERNAL_PUBLIC(PTR, LEN) mark_public(PTR, LEN)
#define HYDRO_TEST_HOOKS
#define HYDRO_NO_PLATFORM_TRNG
#include "../hydrogen.c"

#include <stdlib.h>

#define CTX    "ct_tests"
#define MAXLEN 20000

static uint8_t msg[MAXLEN];
static uint8_t buf[MAXLEN + HYDRO_SECRETBOX_HEADERBYTES];

static void
check(int ret)
{
    mark_public(&ret, sizeof ret);
    if (ret != 0) {
        abort();
    }
}

static void
test_symmetric(void)
{
    static const size_t   lens[] = { 0, 1, 16, 128, 129, 1000, 8192, 8193, MAXLEN };
    uint8_t               key[2 * HYDRO_KEYBYTES];
    uint8_t               header[HYDRO_SESSION_HEADERBYTES];
    uint8_t               out[300];
    hydro_session         tx, rx;
    hydro_session_pair    pair;
    hydro_session_pending pending;
    size_t                i, len;

    for (i = 0; i < sizeof lens / sizeof lens[0]; i++) {
        len = lens[i];
        begin("secretbox");
        hydro_keygen(key);
        hydro_keygen(&key[HYDRO_KEYBYTES]);
        mark_public(key, HYDRO_HEADERBYTES);
        mark_public(&key[HYDRO_KEYBYTES], HYDRO_HEADERBYTES);
        hydro_random_buf(msg, len);
        check(hydro_secretbox_encrypt(buf, sizeof buf, msg, len, 1, CTX, key));
        mark_public(buf, len + HYDRO_SECRETBOX_HEADERBYTES);
        check(hydro_secretbox_decrypt_keyring(msg, sizeof msg, buf,
                                              len + HYDRO_SECRETBOX_HEADERBYTES, 1, CTX, key, 2));
        buf[len + HYDRO_SECRETBOX_HEADERBYTES - 1] ^= 1;
        check(hydro_secretbox_decrypt(msg, sizeof msg, buf, len + HYDRO_SECRETBOX_HEADERBYTES, 1,
                                      CTX, key) +
              1);

        begin("session");
        check(hydro_session_init(&tx, header, CTX, key));
        mark_public(header, sizeof header);
        check(hydro_session_open_keyring(&rx, header, sizeof header, CTX, key, 2));
        hydro_random_buf(msg, len);
        check(hydro_session_encrypt(&tx, buf, sizeof buf, msg, len, "ad", 2));
        mark_public(buf, len + HYDRO_TAGBYTES);
        check(hydro_session_decrypt(&rx, msg, sizeof msg, buf, len + HYDRO_TAGBYTES, "ad",
                                    2));
        hydro_session_absorb(&tx, msg, len);
        hydro_session_ratchet(&tx);
        check(hydro_session_squeeze(&tx, buf, len));
        hydro_session_clone(&rx, &tx);
        check(hydro_session_encrypt_final(&tx, buf, sizeof buf, msg, len, "ad", 2));
        mark_public(buf, len + HYDRO_TAGBYTES);
        check(hydro_session_decrypt_final(&rx, msg, sizeof msg, buf, len + HYDRO_TAGBYTES,
                                          "ad", 2));

        begin("hash");
        hydro_random_buf(msg, len);
        check(hydro_hash_hash(out, sizeof out, msg, len, CTX, key));
    }

    begin("admission");
    check(hydro_session_init_key(&tx, CTX, key));
    check(hydro_session_init_key(&rx, CTX, key));
    check(hydro_session_split(&tx, &pair, HYDRO_ROLE_INITIATOR));
    check(hydro_session_split_pending(&rx, &pending, HYDRO_ROLE_RESPONDER));
    check(hydro_session_encrypt(&pair.tx, buf, sizeof buf, msg, 100, NULL, 0));
    mark_public(buf, 100 + HYDRO_TAGBYTES);
    check(hydro_session_admit(&pending, &pair, NULL, msg, sizeof msg, buf,
                              100 + HYDRO_TAGBYTES, NULL, 0));

    begin("kdf");
    check(hydro_kdf_derive(out, 1, CTX, key));
    check(hydro_kdf_derive_bytes(out, 200, 1, CTX, key));
}

static void
test_pwhash(void)
{
    uint8_t stored[HYDRO_PWHASH_STOREDBYTES];
    uint8_t key[HYDRO_KEYBYTES];
    uint8_t new_key[HYDRO_KEYBYTES];
    uint8_t derived[HYDRO_KEYBYTES];
    char    passwd[20];
    uint8_t salt[HYDRO_PWHASH_SALTBYTES] = { 0 };

    begin("pwhash");
    hydro_keygen(key);
    hydro_keygen(new_key);
    mark_public(key, HYDRO_HEADERBYTES);
    mark_public(new_key, HYDRO_HEADERBYTES);
    hydro_random_buf(passwd, sizeof passwd);
    check(hydro_pwhash_deterministic(derived, passwd, sizeof passwd, CTX, key, salt, 10));
    check(hydro_pwhash_create(stored, derived, passwd, sizeof passwd, CTX, key, 10));
    mark_public(stored, sizeof stored);
    check(hydro_pwhash_verify(stored, sizeof stored, passwd, sizeof passwd, key, 100));
    check(hydro_pwhash_verify(stored, sizeof stored, passwd, sizeof passwd - 1, key, 100) + 1);
    check(hydro_pwhash_upgrade(stored, sizeof stored, key, 20));
    mark_public(stored, sizeof stored);
    check(hydro_pwhash_reencrypt(stored, sizeof stored, key, new_key));
    mark_public(stored, sizeof stored);
    check(hydro_pwhash_derive_static_key(derived, stored, sizeof stored, passwd, sizeof passwd, CTX,
                                         new_key, 100));
}

static void
test_utils(void)
{
    uint8_t a[40];
    uint8_t b[40];
    char    hex[81];

    begin("utils");
    hydro_random_buf(a, sizeof a);
    memcpy(b, a, sizeof b);
    check(hydro_equal(a, b, sizeof a) - 1);
    hydro_bin2hex(hex, sizeof hex, a, sizeof a);
    check(hydro_pad(a, 20, 16, sizeof a) - 32);
    check(hydro_unpad(a, 32, 16) - 20);
}

static void
test_kem(void)
{
    static hydro_kx_keypair kp, copy;
    static uint8_t          packet[HYDRO_KEM_PACKETBYTES];
    hydro_session           a, b;

    begin("kem");
    hydro_kx_keygen(&kp);
    mark_public(kp.pk, sizeof kp.pk);
    mark_public(kp.sk.bytes, HYDRO_HEADERBYTES);
    check(hydro_kx_sk_to_keypair(&copy, &kp.sk));
    check(hydro_kem_encaps(&a, packet, CTX, kp.pk));
    mark_public(packet, sizeof packet);
    check(hydro_kem_decaps(&b, packet, sizeof packet, CTX, &kp));
    begin("kem, implicit rejection");
    packet[100] ^= 1;
    check(hydro_kem_decaps(&b, packet, sizeof packet, CTX, &kp));
}

static void
test_handshakes(void)
{
    static hydro_kx_keypair alice, bob[2];
    static uint8_t          peers[4 * HYDRO_KX_PUBLICKEYBYTES];
    static uint8_t          p1[HYDRO_KX_KK_PACKET1BYTES], p2[HYDRO_KX_XX_PACKET2BYTES];
    static uint8_t          p3[HYDRO_KX_XX_PACKET3BYTES], p4[HYDRO_KX_XX_PACKET4BYTES];
    static uint8_t          pk[HYDRO_KX_PUBLICKEYBYTES];
    uint8_t                 psk[HYDRO_KEYBYTES];
    hydro_kx_state          a, b;
    hydro_session           tx, rx;
    hydro_session_pair      pa, pb;
    hydro_session_pending   pending;
    size_t                  i;

    begin("handshake keys");
    hydro_keygen(psk);
    mark_public(psk, HYDRO_HEADERBYTES);
    hydro_kx_keygen(&alice);
    hydro_kx_keygen(&bob[0]);
    hydro_kx_keygen(&bob[1]);
    mark_public(alice.pk, sizeof alice.pk);
    mark_public(alice.sk.bytes, HYDRO_HEADERBYTES);
    for (i = 0; i < 2; i++) {
        hydro_kx_set_key_id(&bob[i], 7);
        mark_public(bob[i].pk, sizeof bob[i].pk);
        mark_public(bob[i].sk.bytes, HYDRO_HEADERBYTES);
    }

    begin("N");
    check(hydro_kx_n_1(&tx, p1, CTX, psk, bob[1].pk));
    mark_public(p1, HYDRO_KX_N_PACKET1BYTES);
    check(hydro_kx_n_2_keyring(&rx, p1, HYDRO_KX_N_PACKET1BYTES, CTX, psk, bob, 2));

    begin("NK");
    check(hydro_kx_nk_1(&a, p1, CTX, psk, bob[1].pk));
    mark_public(p1, HYDRO_KX_NK_PACKET1BYTES);
    check(hydro_kx_nk_2_keyring(&pending, p2, p1, HYDRO_KX_NK_PACKET1BYTES, CTX, psk, bob, 2));
    mark_public(p2, HYDRO_KX_NK_PACKET2BYTES);
    check(hydro_kx_nk_3(&a, &pa, p2, HYDRO_KX_NK_PACKET2BYTES));

    begin("NN");
    check(hydro_kx_nn_1(&a, p1, CTX, psk));
    mark_public(p1, HYDRO_KX_NN_PACKET1BYTES);
    check(hydro_kx_nn_2(&pending, p2, p1, HYDRO_KX_NN_PACKET1BYTES, CTX, psk));
    mark_public(p2, HYDRO_KX_NN_PACKET2BYTES);
    check(hydro_kx_nn_3(&a, &pa, p2, HYDRO_KX_NN_PACKET2BYTES));

    begin("KK");
    check(hydro_kx_kk_1(&a, p1, CTX, bob[0].pk, &alice));
    mark_public(p1, HYDRO_KX_KK_PACKET1BYTES);
    check(hydro_kx_kk_2(&pending, p2, p1, HYDRO_KX_KK_PACKET1BYTES, CTX, alice.pk, &bob[0]));

    memcpy(peers, bob[0].pk, sizeof bob[0].pk);
    memcpy(&peers[2 * HYDRO_KX_PUBLICKEYBYTES], alice.pk, sizeof alice.pk);
    memcpy(&peers[3 * HYDRO_KX_PUBLICKEYBYTES], bob[1].pk, sizeof bob[1].pk);
    begin("KK with an unknown peer");
    check(hydro_kx_kk_2_keyring(&pending, p2, p1, HYDRO_KX_KK_PACKET1BYTES, CTX, peers, 2, bob, 1));
    begin("KK with many peers");
    check(hydro_kx_kk_2_keyring(&pending, p2, p1, HYDRO_KX_KK_PACKET1BYTES, CTX, peers, 4, bob, 1));
    mark_public(p2, HYDRO_KX_KK_PACKET2BYTES);
    check(hydro_kx_kk_3(&a, &pa, p2, HYDRO_KX_KK_PACKET2BYTES, &alice));
    check(hydro_session_encrypt(&pa.tx, buf, sizeof buf, "", 0, NULL, 0));
    mark_public(buf, HYDRO_TAGBYTES);
    check(hydro_session_admit(&pending, &pb, &i, NULL, 0, buf, HYDRO_TAGBYTES, NULL, 0));

    begin("XX");
    check(hydro_kx_xx_1(&a, p1, CTX, psk));
    mark_public(p1, HYDRO_KX_XX_PACKET1BYTES);
    check(hydro_kx_xx_2(&b, p2, p1, HYDRO_KX_XX_PACKET1BYTES, CTX, psk, &bob[0]));
    mark_public(p2, HYDRO_KX_XX_PACKET2BYTES);
    check(hydro_kx_xx_3a(&a, pk, p2, HYDRO_KX_XX_PACKET2BYTES));
    check(hydro_kx_xx_3b(&a, p3, pk, &alice));
    mark_public(p3, HYDRO_KX_XX_PACKET3BYTES);
    check(hydro_kx_xx_4(&b, &pending, p4, pk, p3, HYDRO_KX_XX_PACKET3BYTES, &bob[0]));
    mark_public(p4, HYDRO_KX_XX_PACKET4BYTES);
    check(hydro_kx_xx_5(&a, &pa, p4, HYDRO_KX_XX_PACKET4BYTES, &alice));
}

static void
test_signatures(void)
{
    static hydro_sign_keypair     kp, copy;
    static hydro_sign_sk_expanded expanded;
    uint8_t                       csig[HYDRO_SIGN_BYTES];

    begin("signature keys");
    hydro_sign_keygen(&kp);
    mark_public(kp.pk, sizeof kp.pk);
    mark_public(kp.sk.bytes, HYDRO_HEADERBYTES);
    mark_public(&kp.sk.bytes[HYDRO_HEADERBYTES + 32], 32);
    check(hydro_sign_sk_to_keypair(&copy, &kp.sk));

    begin("signature");
    check(hydro_sign_create(csig, "message", 7, CTX, &kp.sk));
    mark_public(csig, sizeof csig);
    check(hydro_sign_verify(csig, sizeof csig, "message", 7, CTX, kp.pk));

    begin("signature with an expanded key");
    check(hydro_sign_expand_sk(&expanded, &kp.sk));
    check(hydro_sign_create_expanded(csig, "message", 7, CTX, &expanded));
    mark_public(csig, sizeof csig);
    check(hydro_sign_verify(csig, sizeof csig, "message", 7, CTX, kp.pk));
}

/* wasmcop calls this directly. */
void
run(void)
{
    uint8_t seed[HYDRO_SEEDBYTES] = { 42 };

    mark_secret(seed, sizeof seed);
    hydro_random_inject_entropy(seed, sizeof seed);
    test_symmetric();
    test_pwhash();
    test_utils();
    test_kem();
    test_handshakes();
    test_signatures();
}

#ifndef __wasm__
int
main(int argc, char **argv)
{
    if (argc != 2) {
        puts("usage: test_ct WAYS");
        return 1;
    }
    hydro_internal_test_max_ways = atoi(argv[1]);
    run();

    return 0;
}
#endif

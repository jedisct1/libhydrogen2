/*
 * Checks ML-KEM and UOV against the test vectors of the original schemes.
 * Only the hash functions are different from what the library uses.
 */

#define HYDRO_TEST_STD_PRIMITIVES
#include "../hydrogen.c"

#include "check.h"
#include "vectors/mlkem768_acvp.h"
#include "vectors/pqov_is.h"

#define COUNT(ARRAY) (sizeof(ARRAY) / sizeof *(ARRAY))

static void
test_mlkem(void)
{
    uint8_t dz[64];
    uint8_t ek[HYDRO_INTERNAL_MLKEM_EKBYTES];
    uint8_t ct[HYDRO_INTERNAL_MLKEM_CTBYTES];
    uint8_t ss[HYDRO_INTERNAL_MLKEM_SSBYTES];
    size_t  i;

    for (i = 0; i < COUNT(mlkem768_acvp_keygen_vectors); i++) {
        const mlkem768_acvp_keygen *v = &mlkem768_acvp_keygen_vectors[i];

        hydro_internal_mlkem_keygen(ek, v->d);
        CHECK_AT(memcmp(ek, v->ek, sizeof ek) == 0, v->tc_id);
    }
    for (i = 0; i < COUNT(mlkem768_acvp_encaps_vectors); i++) {
        const mlkem768_acvp_encaps *v = &mlkem768_acvp_encaps_vectors[i];

        hydro_internal_mlkem_encaps(ct, ss, v->ek, v->m);
        CHECK_AT(memcmp(ct, v->c, sizeof ct) == 0, v->tc_id);
        CHECK_AT(memcmp(ss, v->k, sizeof ss) == 0, v->tc_id);
    }
    for (i = 0; i < COUNT(mlkem768_acvp_decaps_seed_vectors); i++) {
        const mlkem768_acvp_decaps_seed *v = &mlkem768_acvp_decaps_seed_vectors[i];

        memcpy(dz, v->d, 32);
        memcpy(&dz[32], v->z, 32);
        hydro_internal_mlkem_keygen(ek, dz);
        hydro_internal_mlkem_decaps(ss, v->c, ek, dz);
        CHECK_AT(memcmp(ss, v->k, sizeof ss) == 0, v->tc_id);
    }
    for (i = 0; i < COUNT(mlkem768_acvp_ek_check_vectors); i++) {
        const mlkem768_acvp_ek_check *v = &mlkem768_acvp_ek_check_vectors[i];

        CHECK_AT(hydro_internal_mlkem_ek_ok(v->ek) == (uint32_t) v->valid, v->tc_id);
    }
}

static void
test_uov(void)
{
    static hydro_sign_keypair     kp;
    static hydro_sign_pk_expanded exp_pk;
    static hydro_sign_sk_expanded exp_sk;
    static uint8_t                sk[32 + sizeof exp_sk.o_p1_s];
    const pqov_is_vector         *v;
    hydro_sign_secret_key         seed = { { HYDRO_SUITE_ID } };
    uint8_t                       csig[HYDRO_SIGN_BYTES];
    uint8_t                       digest[32];
    size_t                        i;

    for (i = 0; i < COUNT(pqov_is_vectors); i++) {
        v = &pqov_is_vectors[i];
        memcpy(&seed.bytes[HYDRO_HEADERBYTES], v->sk_seed, 32);
        CHECK_AT(hydro_sign_sk_to_keypair(&kp, &seed) == 0, v->count);

        /* The original public key is P1 || P2 || P3, and the secret key is sk_seed || O || P1 || S. */
        CHECK_AT(hydro_sign_expand_pk(&exp_pk, kp.pk) == 0, v->count);
        std_sha256(digest, exp_pk.p123, sizeof exp_pk.p123);
        CHECK_AT(memcmp(digest, v->pk_sha256, sizeof digest) == 0, v->count);
        CHECK_AT(hydro_sign_expand_sk(&exp_sk, &kp.sk) == 0, v->count);
        memcpy(sk, v->sk_seed, 32);
        memcpy(&sk[32], exp_sk.o_p1_s, sizeof exp_sk.o_p1_s);
        std_sha256(digest, sk, sizeof sk);
        CHECK_AT(memcmp(digest, v->sk_sha256, sizeof digest) == 0, v->count);

        std_uov_msg     = v->msg;
        std_uov_msg_len = v->mlen;
        memcpy(std_uov_salt, &v->sig[HYDRO_INTERNAL_UOV_WBYTES], sizeof std_uov_salt);
        CHECK_AT(hydro_sign_create(csig, v->msg, v->mlen, "test_std", &kp.sk) == 0, v->count);
        CHECK_AT(memcmp(&csig[HYDRO_HEADERBYTES], v->sig, sizeof v->sig) == 0, v->count);
        CHECK_AT(hydro_sign_verify(csig, sizeof csig, v->msg, v->mlen, "test_std", kp.pk) == 0,
                 v->count);

        memset(csig, 0, sizeof csig);
        CHECK_AT(hydro_sign_create_expanded(csig, v->msg, v->mlen, "test_std", &exp_sk) == 0,
                 v->count);
        CHECK_AT(memcmp(&csig[HYDRO_HEADERBYTES], v->sig, sizeof v->sig) == 0, v->count);
        CHECK_AT(hydro_sign_verify_expanded(csig, sizeof csig, v->msg, v->mlen, "test_std",
                                            &exp_pk) == 0,
                 v->count);
    }
}

int
main(void)
{
    test_mlkem();
    test_uov();

    return report("test_std");
}

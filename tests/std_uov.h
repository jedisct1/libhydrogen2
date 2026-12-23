/*
 * What the original UOV-Is derives with SHAKE256 and AES-128, instead of impl/uov_hash.h.
 * It doesn't use digests of the message or of the public key, and only 16 bytes of `pk_seed`.
 */

#include "std_primitives.h"

typedef std_aes128 hydro_internal_uov_stream;

/* Set by the test before it signs or verifies. */
static const uint8_t *std_uov_msg;
static size_t         std_uov_msg_len;
static uint8_t        std_uov_salt[HYDRO_INTERNAL_UOV_SALTBYTES];

static void
hydro_internal_uov_expand_seed(uint8_t       pk_seed[HYDRO_INTERNAL_UOV_PKSEEDBYTES],
                               uint8_t       o[HYDRO_INTERNAL_UOV_OBYTES],
                               const uint8_t sk_seed[32])
{
    std_sponge ctx;

    std_sponge_init(&ctx, STD_SHAKE256);
    std_sponge_absorb(&ctx, sk_seed, 32);
    memset(pk_seed, 0, HYDRO_INTERNAL_UOV_PKSEEDBYTES);
    std_sponge_squeeze(&ctx, pk_seed, 16);
    std_sponge_squeeze(&ctx, o, HYDRO_INTERNAL_UOV_OBYTES);
}

static void
hydro_internal_uov_stream_start(hydro_internal_uov_stream *stream,
                                const uint8_t              pk_seed[HYDRO_INTERNAL_UOV_PKSEEDBYTES])
{
    std_aes128_init(stream, pk_seed);
}

static void
hydro_internal_uov_stream_read(const hydro_internal_uov_stream *stream, uint8_t *out, size_t len,
                               uint32_t index)
{
    uint8_t  counter[16] = { 0 };
    uint32_t aes_index   = index * (HYDRO_INTERNAL_BLOCKBYTES / 16);
    size_t   i;

    for (i = 0; i < len; i += 16) {
        std_store32_be(&counter[12], aes_index++);
        std_aes128_encrypt(stream, &out[i], counter);
    }
}

static void
hydro_internal_uov_pk_digest(uint8_t       digest[32],
                             const uint8_t pk_seed[HYDRO_INTERNAL_UOV_PKSEEDBYTES],
                             const uint8_t p3[HYDRO_INTERNAL_UOV_P3BYTES])
{
    (void) pk_seed;
    (void) p3;
    memset(digest, 0, 32);
}

static void
hydro_internal_uov_salt(uint8_t salt[HYDRO_INTERNAL_UOV_SALTBYTES], const uint8_t rnd[16],
                        const uint8_t sk[HYDRO_SIGN_SECRETKEYBYTES],
                        const uint8_t msg_digest[HYDRO_INTERNAL_UOV_MSGDIGESTBYTES])
{
    (void) rnd;
    (void) sk;
    (void) msg_digest;
    memcpy(salt, std_uov_salt, HYDRO_INTERNAL_UOV_SALTBYTES);
}

static void
hydro_internal_uov_target(uint8_t       y[HYDRO_INTERNAL_GFVEC_BYTES],
                          const uint8_t header[HYDRO_HEADERBYTES], const uint8_t pk_digest[32],
                          const uint8_t msg_digest[HYDRO_INTERNAL_UOV_MSGDIGESTBYTES],
                          const uint8_t salt[HYDRO_INTERNAL_UOV_SALTBYTES])
{
    (void) header;
    (void) pk_digest;
    (void) msg_digest;
    std_hash(y, HYDRO_INTERNAL_GFVEC_BYTES, STD_SHAKE256, std_uov_msg, std_uov_msg_len, salt,
             HYDRO_INTERNAL_UOV_SALTBYTES);
}

static void
hydro_internal_uov_vinegar(uint8_t       v[HYDRO_INTERNAL_UOV_VBYTES],
                           const uint8_t sk[HYDRO_SIGN_SECRETKEYBYTES],
                           const uint8_t msg_digest[HYDRO_INTERNAL_UOV_MSGDIGESTBYTES],
                           const uint8_t salt[HYDRO_INTERNAL_UOV_SALTBYTES], uint8_t counter)
{
    std_sponge ctx;

    (void) msg_digest;
    std_sponge_init(&ctx, STD_SHAKE256);
    std_sponge_absorb(&ctx, std_uov_msg, std_uov_msg_len);
    std_sponge_absorb(&ctx, salt, HYDRO_INTERNAL_UOV_SALTBYTES);
    std_sponge_absorb(&ctx, &sk[HYDRO_INTERNAL_UOV_SK_SEED], 32);
    std_sponge_absorb(&ctx, &counter, 1);
    std_sponge_squeeze(&ctx, v, HYDRO_INTERNAL_UOV_VBYTES);
}

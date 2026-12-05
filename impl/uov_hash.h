typedef struct hydro_internal_uov_stream {
    uint64_t st[25];
} hydro_internal_uov_stream;

static void
hydro_internal_uov_expand_seed(uint8_t       pk_seed[HYDRO_INTERNAL_UOV_PKSEEDBYTES],
                               uint8_t       o[HYDRO_INTERNAL_UOV_OBYTES],
                               const uint8_t sk_seed[32])
{
    uint64_t st[25];

    hydro_internal_labeled_setup(st, sk_seed, "uov_skex", HYDRO_INTERNAL_TRAILER_EMPTY);
    hydro_internal_extract(pk_seed, HYDRO_INTERNAL_UOV_PKSEEDBYTES, st, 0);
    /* The first block has the seed, then the start of O. */
    hydro_internal_extract(o, HYDRO_INTERNAL_BLOCKBYTES - HYDRO_INTERNAL_UOV_PKSEEDBYTES, st,
                           HYDRO_INTERNAL_UOV_PKSEEDBYTES);
    hydro_internal_stream_start(st);
    hydro_internal_stream_read(&o[HYDRO_INTERNAL_BLOCKBYTES - HYDRO_INTERNAL_UOV_PKSEEDBYTES],
                               HYDRO_INTERNAL_UOV_OBYTES - HYDRO_INTERNAL_BLOCKBYTES +
                                   HYDRO_INTERNAL_UOV_PKSEEDBYTES,
                               st, 1);
    hydro_internal_wipe_lanes(st, 25);
}

static void
hydro_internal_uov_stream_start(hydro_internal_uov_stream *stream,
                                const uint8_t              pk_seed[HYDRO_INTERNAL_UOV_PKSEEDBYTES])
{
    hydro_internal_labeled_setup(stream->st, pk_seed, "uov_p12_", HYDRO_INTERNAL_TRAILER_EMPTY);
    hydro_internal_stream_start(stream->st);
}

static void
hydro_internal_uov_stream_read(const hydro_internal_uov_stream *stream,
                               uint8_t *__counted_by(len) out, size_t len, uint32_t index)
{
    hydro_internal_stream_read(out, len, stream->st, index);
}

/* The key ID is not included, because it can be changed. */
static void
hydro_internal_uov_pk_digest(uint8_t       digest[32],
                             const uint8_t pk_seed[HYDRO_INTERNAL_UOV_PKSEEDBYTES],
                             const uint8_t p3[HYDRO_INTERNAL_UOV_P3BYTES])
{
    const uint8_t    suite_id[1] = { HYDRO_SUITE_ID };
    uint8_t          label[8];
    hydro_hash_state state;

    HYDRO_INTERNAL_WIPE_OBJECT(&state);
    hydro_internal_copy_label(label, "uov_pkd_");
    hydro_internal_duplex_setup(state.root_st, hydro_internal_in(NULL, 0), 0, label, sizeof label,
                                HYDRO_INTERNAL_TRAILER_EMPTY);
    hydro_internal_hash_start(&state);
    hydro_internal_hash_absorb(&state, suite_id, sizeof suite_id);
    hydro_internal_hash_absorb(&state, pk_seed, HYDRO_INTERNAL_UOV_PKSEEDBYTES);
    hydro_internal_hash_absorb(&state, p3, HYDRO_INTERNAL_UOV_P3BYTES);
    hydro_internal_hash_finish(&state, digest, 32);
}

#define HYDRO_INTERNAL_UOV_INPUTBYTES                                  \
    (HYDRO_HEADERBYTES + 8 + 32 + HYDRO_INTERNAL_UOV_MSGDIGESTBYTES + \
     HYDRO_INTERNAL_UOV_SALTBYTES)

static void
hydro_internal_uov_salt(uint8_t salt[HYDRO_INTERNAL_UOV_SALTBYTES], const uint8_t rnd[16],
                        const uint8_t sk[HYDRO_SIGN_SECRETKEYBYTES],
                        const uint8_t msg_digest[HYDRO_INTERNAL_UOV_MSGDIGESTBYTES])
{
    uint8_t in[HYDRO_HEADERBYTES + 8 + 16 + 32 + HYDRO_INTERNAL_UOV_MSGDIGESTBYTES];

    hydro_internal_memcpy(in, sk, HYDRO_HEADERBYTES);
    hydro_internal_copy_label(&in[HYDRO_HEADERBYTES], "uov_salt");
    hydro_internal_memcpy(&in[HYDRO_HEADERBYTES + 8], rnd, 16);
    hydro_internal_memcpy(&in[HYDRO_HEADERBYTES + 8 + 16], &sk[HYDRO_INTERNAL_UOV_SK_DIGEST], 32);
    hydro_internal_memcpy(&in[HYDRO_HEADERBYTES + 8 + 16 + 32], msg_digest,
                          HYDRO_INTERNAL_UOV_MSGDIGESTBYTES);
    hydro_internal_prf(salt, HYDRO_INTERNAL_UOV_SALTBYTES, &sk[HYDRO_INTERNAL_UOV_SK_SEED], 32, in,
                       sizeof in, HYDRO_INTERNAL_TRAILER_EMPTY);
}

/* What the target and the vinegar variables are computed from. */
static void
hydro_internal_uov_input(uint8_t       in[HYDRO_INTERNAL_UOV_INPUTBYTES],
                         const uint8_t header[HYDRO_HEADERBYTES], const char label[8],
                         const uint8_t pk_digest[32],
                         const uint8_t msg_digest[HYDRO_INTERNAL_UOV_MSGDIGESTBYTES],
                         const uint8_t salt[HYDRO_INTERNAL_UOV_SALTBYTES])
{
    hydro_internal_memcpy(in, header, HYDRO_HEADERBYTES);
    hydro_internal_copy_label(&in[HYDRO_HEADERBYTES], label);
    hydro_internal_memcpy(&in[HYDRO_HEADERBYTES + 8], pk_digest, 32);
    hydro_internal_memcpy(&in[HYDRO_HEADERBYTES + 8 + 32], msg_digest,
                          HYDRO_INTERNAL_UOV_MSGDIGESTBYTES);
    hydro_internal_memcpy(&in[HYDRO_INTERNAL_UOV_INPUTBYTES - HYDRO_INTERNAL_UOV_SALTBYTES], salt,
                          HYDRO_INTERNAL_UOV_SALTBYTES);
}

static void
hydro_internal_uov_target(uint8_t       y[HYDRO_INTERNAL_GFVEC_BYTES],
                          const uint8_t header[HYDRO_HEADERBYTES], const uint8_t pk_digest[32],
                          const uint8_t msg_digest[HYDRO_INTERNAL_UOV_MSGDIGESTBYTES],
                          const uint8_t salt[HYDRO_INTERNAL_UOV_SALTBYTES])
{
    uint8_t in[HYDRO_INTERNAL_UOV_INPUTBYTES];

    hydro_internal_uov_input(in, header, "uov_y___", pk_digest, msg_digest, salt);
    hydro_internal_prf(y, HYDRO_INTERNAL_GFVEC_BYTES, hydro_internal_in(NULL, 0), 0, in, sizeof in,
                       HYDRO_INTERNAL_TRAILER_EMPTY);
}

static void
hydro_internal_uov_vinegar(uint8_t       v[HYDRO_INTERNAL_UOV_VBYTES],
                           const uint8_t sk[HYDRO_SIGN_SECRETKEYBYTES],
                           const uint8_t msg_digest[HYDRO_INTERNAL_UOV_MSGDIGESTBYTES],
                           const uint8_t salt[HYDRO_INTERNAL_UOV_SALTBYTES], uint8_t counter)
{
    uint8_t in[HYDRO_INTERNAL_UOV_INPUTBYTES + 1];

    hydro_internal_uov_input(in, sk, "uov_vin_", &sk[HYDRO_INTERNAL_UOV_SK_DIGEST], msg_digest,
                             salt);
    in[HYDRO_INTERNAL_UOV_INPUTBYTES] = counter;
    hydro_internal_prf(v, HYDRO_INTERNAL_UOV_VBYTES, &sk[HYDRO_INTERNAL_UOV_SK_SEED], 32, in,
                       sizeof in, HYDRO_INTERNAL_TRAILER_EMPTY);
}

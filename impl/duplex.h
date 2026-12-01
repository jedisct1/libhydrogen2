/*
 * Every use of the permutation has its own value.
 * They include the final bit that FlightDeck adds to its trailers.
 */
#define HYDRO_INTERNAL_TRAILER_BLOCK     0x01 /* Keys, and blocks that are not the last one */
#define HYDRO_INTERNAL_TRAILER_COUNTER   0x02 /* Output blocks after the first one */
#define HYDRO_INTERNAL_TRAILER_CV        0x04 /* End of a chunk after the first one */
#define HYDRO_INTERNAL_TRAILER_EMPTY     0x03
#define HYDRO_INTERNAL_TRAILER_INIT      0x06
#define HYDRO_INTERNAL_TRAILER_RATCHET   0x07
#define HYDRO_INTERNAL_TRAILER_AD_ONLY   0x0c
#define HYDRO_INTERNAL_TRAILER_AD        0x0d
#define HYDRO_INTERNAL_TRAILER_AT        0x0e
#define HYDRO_INTERNAL_TRAILER_FINAL     0x0f
#define HYDRO_INTERNAL_TRAILER_TAG       0x1d
#define HYDRO_INTERNAL_TRAILER_MESSAGE   0x1e
#define HYDRO_INTERNAL_TRAILER_SPLIT     0x1f
#define HYDRO_INTERNAL_TRAILER_MLKEM_XOF 0x30
#define HYDRO_INTERNAL_TRAILER_MLKEM_PRF 0x31
#define HYDRO_INTERNAL_TRAILER_MLKEM_H   0x32
#define HYDRO_INTERNAL_TRAILER_MLKEM_G   0x33
#define HYDRO_INTERNAL_TRAILER_MLKEM_J   0x34

static inline uint64_t
hydro_internal_trailer_lane(uint8_t trailer, bool full)
{
    unsigned int below = trailer;

    below |= below >> 1;
    below |= below >> 2;
    below |= below >> 4;
    return (uint64_t) (trailer + ((below - (below >> 1)) << (full ? 1 : 0))) |
           ((uint64_t) 0x80 << 56);
}

static void
hydro_internal_duplex_absorb(uint64_t st[25], const uint8_t *__counted_by(len) in, size_t len,
                             uint8_t trailer)
{
    uint64_t lane = 0x01;
    size_t   i;

    for (i = 0; i < len / 8; i++) {
        st[i] = hydro_internal_load64_le(&in[8 * i]);
    }
    if (len < HYDRO_INTERNAL_BLOCKBYTES) {
        for (i = len; i % 8 != 0; i--) {
            lane = (lane << 8) | in[i - 1];
        }
        st[len / 8] = lane;
        for (i = len / 8 + 1; i < HYDRO_INTERNAL_BLOCKBYTES / 8; i++) {
            st[i] = 0;
        }
    }
    st[16] ^= hydro_internal_trailer_lane(trailer, len == HYDRO_INTERNAL_BLOCKBYTES);
    hydro_internal_keccak12(st);
}

/* The key can have up to 128 bytes. */
static void
hydro_internal_duplex_init(uint64_t st[25], const uint8_t *__counted_by(key_len) key,
                           size_t key_len)
{
    /* Blocks overwrite the rest of the state. */
    static const uint64_t after_empty_key[HYDRO_INTERNAL_INNERLANES] = {
        0x5ddcd29d8467a4ebULL, 0xcd3efbef2f6ce29aULL, 0xa8d3312d5f599c82ULL,
        0x678b9d2f4614e912ULL, 0x3f21c4ca810e4712ULL, 0x7de321afbf58c43cULL,
        0x58c884507c10f30aULL, 0x066fe52518bca295ULL, 0x40fa6b9e0b729858ULL
    };
    int i;

    for (i = 0; i < 16; i++) {
        st[i] = 0;
    }
    if (key_len == 0) {
        hydro_internal_copy_lanes(&st[16], after_empty_key, HYDRO_INTERNAL_INNERLANES);
        return;
    }
    for (i = 16; i < 25; i++) {
        st[i] = 0;
    }
    hydro_internal_duplex_absorb(st, key, key_len, HYDRO_INTERNAL_TRAILER_BLOCK);
}

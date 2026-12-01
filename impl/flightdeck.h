/*
 * FlightDeck: input and output of any length.
 *
 * Input is cut into chunks of 8192 bytes.
 * The main state absorbs the first one.
 * Every other chunk has its own state, and the main state only absorbs the first 64 bytes of it.
 *
 * The first 128 bytes of output come from the main state, and the rest comes from counter blocks.
 */

/* Up to 8192 bytes. */
static void
hydro_internal_absorb_chunk(uint64_t st[25], const uint8_t *__counted_by(len) in, size_t len,
                            uint8_t trailer)
{
    size_t pos;

    for (pos = 0; len - pos > HYDRO_INTERNAL_BLOCKBYTES; pos += HYDRO_INTERNAL_BLOCKBYTES) {
        hydro_internal_duplex_absorb(st, &in[pos], HYDRO_INTERNAL_BLOCKBYTES,
                                     HYDRO_INTERNAL_TRAILER_BLOCK);
    }
    hydro_internal_duplex_absorb(st, &in[pos], len - pos, trailer);
}

static void
hydro_internal_xor_state(uint8_t *__counted_by(len) buf, size_t len, const uint64_t st[25],
                         size_t skip)
{
    size_t i = 0;
    size_t j;

    while (i < len) {
        if (skip % 8 == 0 && len - i >= 8) {
            hydro_internal_store64_le(&buf[i], hydro_internal_load64_le(&buf[i]) ^ st[skip / 8]);
            i += 8;
            skip += 8;
        } else {
            j = skip % 8;
            buf[i] ^= (uint8_t) (st[skip / 8] >> (8 * j));
            i++;
            skip++;
        }
    }
}

/* Up to 128 bytes. */
static void
hydro_internal_extract(uint8_t *__counted_by(len) out, size_t len, const uint64_t st[25],
                       size_t skip)
{
    hydro_internal_memset(out, 0, len);
    hydro_internal_xor_state(out, len, st, skip);
}

/*
 * Absorbs as many whole chunks as the CPU can do at once, or a single one, that can be short.
 * `inner` gets the end of the state of the first chunk.
 * Returns the number of chunks.
 */
static size_t
hydro_internal_absorb_some_chunks(
    uint64_t       inner[HYDRO_INTERNAL_INNERLANES],
    uint8_t        cvs[HYDRO_INTERNAL_MAX_WAYS * HYDRO_INTERNAL_CVBYTES],
    const uint64_t start[HYDRO_INTERNAL_INNERLANES], const uint8_t *__counted_by(len) in,
    size_t len, uint8_t first)
{
    uint64_t st[25];
    size_t   count;

    count = hydro_internal_absorb_chunks(
        inner, cvs, start, in, len / HYDRO_INTERNAL_CHUNKBYTES,
        hydro_internal_trailer_lane(first, true),
        hydro_internal_trailer_lane(HYDRO_INTERNAL_TRAILER_BLOCK, true),
        hydro_internal_trailer_lane(HYDRO_INTERNAL_TRAILER_CV, true));
    if (count > 0) {
        return count;
    }
    hydro_internal_copy_lanes(&st[16], start, HYDRO_INTERNAL_INNERLANES);
    hydro_internal_absorb_chunk(st, in, HYDRO_INTERNAL_MIN(len, HYDRO_INTERNAL_CHUNKBYTES), first);
    hydro_internal_extract(cvs, HYDRO_INTERNAL_CVBYTES, st, 0);
    hydro_internal_copy_lanes(inner, &st[16], HYDRO_INTERNAL_INNERLANES);
    hydro_internal_wipe_lanes(st, 25);

    return 1;
}

static HYDRO_INTERNAL_NOINLINE void
hydro_internal_absorb_tree(uint64_t st[25], const uint8_t *__counted_by(len) in, size_t len,
                           uint8_t trailer)
{
    uint64_t start[HYDRO_INTERNAL_INNERLANES];
    uint64_t inner[HYDRO_INTERNAL_INNERLANES];
    uint8_t  cvs[(1 + HYDRO_INTERNAL_MAX_WAYS) * HYDRO_INTERNAL_CVBYTES];
    size_t   cvs_len;
    size_t   whole;
    size_t   count;
    size_t   pos;
    size_t   i;

    hydro_internal_copy_lanes(start, &st[16], HYDRO_INTERNAL_INNERLANES);
    count = hydro_internal_absorb_some_chunks(&st[16], cvs, start, in, len,
                                              HYDRO_INTERNAL_TRAILER_BLOCK);
    pos   = count * HYDRO_INTERNAL_CHUNKBYTES;

    cvs_len = (count - 1) * HYDRO_INTERNAL_CVBYTES;
    hydro_internal_move(cvs, sizeof cvs, 0, HYDRO_INTERNAL_CVBYTES, cvs_len);

    while (pos < len) {
        whole = cvs_len - cvs_len % HYDRO_INTERNAL_BLOCKBYTES;
        for (i = 0; i < whole; i += HYDRO_INTERNAL_BLOCKBYTES) {
            hydro_internal_duplex_absorb(st, &cvs[i], HYDRO_INTERNAL_BLOCKBYTES,
                                         HYDRO_INTERNAL_TRAILER_BLOCK);
        }
        cvs_len -= whole;
        hydro_internal_move(cvs, sizeof cvs, 0, whole, cvs_len);

        count = hydro_internal_absorb_some_chunks(inner, &cvs[cvs_len], start, &in[pos], len - pos,
                                                  HYDRO_INTERNAL_TRAILER_CV);
        cvs_len += count * HYDRO_INTERNAL_CVBYTES;
        pos += HYDRO_INTERNAL_MIN(len - pos, count * HYDRO_INTERNAL_CHUNKBYTES);
    }
    hydro_internal_absorb_chunk(st, cvs, cvs_len, trailer);

    hydro_internal_wipe_lanes(start, HYDRO_INTERNAL_INNERLANES);
    hydro_internal_wipe_lanes(inner, HYDRO_INTERNAL_INNERLANES);
    hydro_internal_wipe(cvs, sizeof cvs);
}

static void
hydro_internal_deck_absorb(uint64_t st[25], const uint8_t *__counted_by(len) in, size_t len,
                           uint8_t trailer)
{
    if (len > HYDRO_INTERNAL_CHUNKBYTES) {
        hydro_internal_absorb_tree(st, in, len, trailer);
    } else {
        hydro_internal_absorb_chunk(st, in, len, trailer);
    }
}

static void
hydro_internal_counter_inner(uint64_t       inner[HYDRO_INTERNAL_INNERLANES],
                             const uint64_t st_inner[HYDRO_INTERNAL_INNERLANES])
{
    hydro_internal_copy_lanes(inner, st_inner, HYDRO_INTERNAL_INNERLANES);
    inner[0] ^= hydro_internal_trailer_lane(HYDRO_INTERNAL_TRAILER_COUNTER, true);
}

static void
hydro_internal_counter_block(uint64_t st[25], const uint64_t inner[HYDRO_INTERNAL_INNERLANES],
                             uint64_t index)
{
    int i;

    st[0] = index;
    for (i = 1; i < 16; i++) {
        st[i] = 0;
    }
    hydro_internal_copy_lanes(&st[16], inner, HYDRO_INTERNAL_INNERLANES);
    hydro_internal_keccak12(st);
}

/* `st` is only scratch space. */
static void
hydro_internal_xor_counter_blocks(uint8_t *__counted_by(len) buf, size_t len, uint64_t st[25],
                                  const uint64_t inner[HYDRO_INTERNAL_INNERLANES], uint64_t index)
{
    size_t pos = 0;
    size_t n;

    while (pos < len) {
        n = hydro_internal_xor_blocks(&buf[pos], len - pos, inner, index);
        if (n == 0) {
            n = HYDRO_INTERNAL_MIN(len - pos, HYDRO_INTERNAL_BLOCKBYTES);
            hydro_internal_counter_block(st, inner, index);
            hydro_internal_xor_state(&buf[pos], n, st, 0);
        }
        pos += n;
        index += n / HYDRO_INTERNAL_BLOCKBYTES;
    }
}

/* Also wipes `st`. */
static void
hydro_internal_deck_xor_final(uint64_t st[25], uint8_t *__counted_by(len) buf, size_t len)
{
    const size_t n = HYDRO_INTERNAL_MIN(len, HYDRO_INTERNAL_BLOCKBYTES);
    uint64_t     inner[HYDRO_INTERNAL_INNERLANES];

    hydro_internal_xor_state(buf, n, st, 0);
    if (n < len) {
        hydro_internal_counter_inner(inner, &st[16]);
        hydro_internal_xor_counter_blocks(&buf[n], len - n, st, inner, 1);
        hydro_internal_wipe_lanes(inner, HYDRO_INTERNAL_INNERLANES);
    }
    hydro_internal_wipe_lanes(st, 25);
}

/* Also wipes `st`. */
static void
hydro_internal_deck_squeeze_final(uint64_t st[25], uint8_t *__counted_by(len) out, size_t len)
{
    hydro_internal_memset(out, 0, len);
    hydro_internal_deck_xor_final(st, out, len);
}

/* The key can be empty, and the block can have up to 8192 bytes. */
static void
hydro_internal_duplex_setup(uint64_t st[25], const uint8_t *__counted_by(key_len) key,
                            size_t key_len, const uint8_t *__counted_by(block_len) block,
                            size_t block_len, uint8_t trailer)
{
    hydro_internal_duplex_init(st, key, key_len);
    hydro_internal_absorb_chunk(st, block, block_len, trailer);
}

/* The input can have up to 8192 bytes. */
static void
hydro_internal_prf(uint8_t *__counted_by(out_len) out, size_t out_len,
                   const uint8_t *__counted_by(key_len) key, size_t key_len,
                   const uint8_t *__counted_by(in_len) in, size_t in_len, uint8_t trailer)
{
    uint64_t st[25];

    hydro_internal_duplex_setup(st, key, key_len, in, in_len, trailer);
    hydro_internal_deck_squeeze_final(st, out, out_len);
}

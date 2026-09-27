/*
 * The last block of a chunk is absorbed differently, and we can't know that it's the last one before we get more data.
 * So the last block always waits in a buffer, and a chunk only ends when the next one starts.
 */

static int
hydro_internal_hash_setup(uint64_t st[25], const char ctx[HYDRO_CONTEXTBYTES], const uint8_t *key)
{
    if (key == NULL) {
        hydro_internal_unkeyed_setup(st, HYDRO_INTERNAL_MODE_HASH_UNKEYED, ctx);
        return 0;
    }
    if (key[0] != HYDRO_SUITE_ID) {
        return -1;
    }
    hydro_internal_keyed_setup(st, key, HYDRO_INTERNAL_MODE_HASH_KEYED, ctx);

    return 0;
}

int
hydro_hash_hash(uint8_t *out, size_t out_len, const void *in, size_t in_len,
                const char ctx[HYDRO_CONTEXTBYTES], const uint8_t key[HYDRO_KEYBYTES])
{
    uint8_t *buf;
    uint64_t st[25];

    if (out == NULL || (in == NULL && in_len > 0) || ctx == NULL) {
        return HYDRO_INTERNAL_MISUSE(BAD_ARGUMENT);
    }
    if (out_len < HYDRO_HASH_BYTES_MIN) {
        return HYDRO_INTERNAL_MISUSE(BAD_LENGTH);
    }
    buf = hydro_internal_out(out, out_len);
    if (hydro_internal_hash_setup(st, ctx, key) != 0) {
        hydro_internal_memset(buf, 0, out_len);
        return -1;
    }
    hydro_internal_deck_absorb(st, hydro_internal_in(in, in_len), in_len,
                               HYDRO_INTERNAL_TRAILER_EMPTY);
    hydro_internal_deck_squeeze_final(st, buf, out_len);

    return 0;
}

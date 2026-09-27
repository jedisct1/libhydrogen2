#define HYDRO_INTERNAL_MODE_HASH_UNKEYED   0x0a
#define HYDRO_INTERNAL_MODE_HASH_KEYED     0x0b

#define HYDRO_INTERNAL_INITBYTES       (HYDRO_HEADERBYTES + 1 + HYDRO_CONTEXTBYTES)

static void
hydro_internal_init_block(uint8_t       block[HYDRO_INTERNAL_INITBYTES],
                          const uint8_t header[HYDRO_HEADERBYTES], uint8_t mode,
                          const char ctx[HYDRO_CONTEXTBYTES])
{
    hydro_internal_memcpy(block, header, HYDRO_HEADERBYTES);
    block[HYDRO_HEADERBYTES] = mode;
    hydro_internal_copy_label(&block[HYDRO_HEADERBYTES + 1], ctx);
}

static void
hydro_internal_unkeyed_setup(uint64_t st[25], uint8_t mode, const char ctx[HYDRO_CONTEXTBYTES])
{
    uint8_t block[1 + 1 + HYDRO_CONTEXTBYTES];

    block[0] = HYDRO_SUITE_ID;
    block[1] = mode;
    hydro_internal_copy_label(&block[2], ctx);
    hydro_internal_duplex_setup(st, hydro_internal_in(NULL, 0), 0, block, sizeof block,
                                HYDRO_INTERNAL_TRAILER_INIT);
}

static void
hydro_internal_keyed_setup(uint64_t st[25], const uint8_t key[HYDRO_KEYBYTES], uint8_t mode,
                           const char ctx[HYDRO_CONTEXTBYTES])
{
    uint8_t block[HYDRO_INTERNAL_INITBYTES];

    hydro_internal_init_block(block, key, mode, ctx);
    hydro_internal_duplex_setup(st, &key[HYDRO_HEADERBYTES], HYDRO_KEYBYTES - HYDRO_HEADERBYTES,
                                block, sizeof block, HYDRO_INTERNAL_TRAILER_INIT);
}

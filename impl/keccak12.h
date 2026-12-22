#define HYDRO_INTERNAL_BLOCKBYTES 128
#define HYDRO_INTERNAL_CHUNKBYTES 8192
#define HYDRO_INTERNAL_CVBYTES    64

#define HYDRO_INTERNAL_INNERLANES 9 /* Blocks don't overwrite these */

#include "keccak12/round.h"
#include "keccak12/scalar64.h"

/* NEON is too slow without the SHA-3 instructions. */
#if HYDRO_INTERNAL_GNUC && defined(__x86_64__)
#    include <immintrin.h>
#    include "keccak12/sse2.h"
#    include "keccak12/avx2.h"
#    include "keccak12/avx512.h"
#    define HYDRO_INTERNAL_MAX_WAYS 8
#elif HYDRO_INTERNAL_LITTLE_ENDIAN && defined(__aarch64__) && defined(__ARM_FEATURE_SHA3)
#    include <arm_neon.h>
#    include "keccak12/neon.h"
#    define HYDRO_INTERNAL_MAX_WAYS 2
#elif HYDRO_INTERNAL_GNUC && defined(__wasm_simd128__)
#    include <wasm_simd128.h>
#    include "keccak12/wasm_simd128.h"
#    define HYDRO_INTERNAL_MAX_WAYS 2
#else
#    define HYDRO_INTERNAL_MAX_WAYS 1
#endif

#ifdef HYDRO_TEST_HOOKS
__unsafe int hydro_internal_test_max_ways = HYDRO_INTERNAL_MAX_WAYS;
#endif

#if HYDRO_INTERNAL_MAX_WAYS > 1
static inline int
hydro_internal_ways(void)
{
    int ways = HYDRO_INTERNAL_MAX_WAYS;

#    ifdef __x86_64__
    __unsafe
    {
        ways = __builtin_cpu_supports("avx512f") ? 8 : __builtin_cpu_supports("avx2") ? 4 : 2;
    }
#    endif
#    ifdef HYDRO_TEST_HOOKS
    ways = HYDRO_INTERNAL_MIN(ways, hydro_internal_test_max_ways);
#    endif
    return ways;
}
#endif

/*
 * Returns how many chunks were absorbed, or 0 if there aren't enough of them.
 *
 * `first`, `middle` and `last` are added to lane 16: `first` at the end of the first chunk, `last` at the end of the other ones, and `middle` everywhere else.
 * `inner` gets the end of the first state, and `cvs` all the chaining values.
 *
 * Some states can be unused: four of them are almost as fast as one.
 */
static inline size_t
hydro_internal_absorb_chunks(uint64_t       inner[HYDRO_INTERNAL_INNERLANES],
                             uint8_t        cvs[HYDRO_INTERNAL_MAX_WAYS * HYDRO_INTERNAL_CVBYTES],
                             const uint64_t start[HYDRO_INTERNAL_INNERLANES],
                             const uint8_t *__counted_by(count * HYDRO_INTERNAL_CHUNKBYTES) in,
                             size_t count, uint64_t first, uint64_t middle, uint64_t last)
{
#if HYDRO_INTERNAL_MAX_WAYS > 1
    const int ways = hydro_internal_ways();
#    if HYDRO_INTERNAL_MAX_WAYS == 8
    size_t n;
#    endif

    if (count < 2 || ways < 2) {
        return 0;
    }
#    if HYDRO_INTERNAL_MAX_WAYS == 8
    if (count > 4 && ways >= 8) {
        n = HYDRO_INTERNAL_MIN(count, 8);
        hydro_internal_absorb_chunks_x8(inner, cvs, start, in, n, first, middle, last);
        return n;
    }
    if (ways >= 4) {
        n = HYDRO_INTERNAL_MIN(count, 4);
        hydro_internal_absorb_chunks_x4(inner, cvs, start, in, n, first, middle, last);
        return n;
    }
#    endif
    hydro_internal_absorb_chunks_x2(inner, cvs, start, in, first, middle, last);
    return 2;
#else
    (void) inner;
    (void) cvs;
    (void) start;
    (void) in;
    (void) count;
    (void) first;
    (void) middle;
    (void) last;
    return 0;
#endif
}

#if HYDRO_INTERNAL_MAX_WAYS > 1
/* `len` has to be 2, 4 or 8 blocks. */
static inline void
hydro_internal_xor_whole_blocks(uint8_t *__counted_by(len) buf, size_t len,
                                const uint64_t inner[HYDRO_INTERNAL_INNERLANES], uint64_t index)
{
#    if HYDRO_INTERNAL_MAX_WAYS == 8
    if (len >= 8 * HYDRO_INTERNAL_BLOCKBYTES) {
        hydro_internal_xor_blocks_x8(buf, inner, index);
        return;
    }
    if (len >= 4 * HYDRO_INTERNAL_BLOCKBYTES) {
        hydro_internal_xor_blocks_x4(buf, inner, index);
        return;
    }
#    else
    (void) len;
#    endif
    hydro_internal_xor_blocks_x2(buf, inner, index);
}
#endif

/*
 * Computes several counter blocks at once.
 * Returns how many bytes were done, or 0.
 * `inner` must already include the trailer.
 */
static inline size_t
hydro_internal_xor_blocks(uint8_t *__counted_by(len) buf, size_t len,
                          const uint64_t inner[HYDRO_INTERNAL_INNERLANES], uint64_t index)
{
#if HYDRO_INTERNAL_MAX_WAYS > 1
    uint8_t   tmp[HYDRO_INTERNAL_MAX_WAYS * HYDRO_INTERNAL_BLOCKBYTES];
    const int ways = hydro_internal_ways();
    size_t    size = 2 * HYDRO_INTERNAL_BLOCKBYTES;

    if (len <= HYDRO_INTERNAL_BLOCKBYTES || ways < 2) {
        return 0;
    }
    if (ways >= 4) {
        size *= ways == 8 && len > 4 * HYDRO_INTERNAL_BLOCKBYTES ? 4 : 2;
    }
    if (len >= size) {
        hydro_internal_xor_whole_blocks(buf, size, inner, index);
        return size;
    }
    hydro_internal_memset(tmp, 0, size);
    hydro_internal_xor_whole_blocks(tmp, size, inner, index);
    hydro_internal_xor(buf, tmp, len);
    hydro_internal_wipe(tmp, size);
    return len;
#else
    (void) buf;
    (void) len;
    (void) inner;
    (void) index;
    return 0;
#endif
}

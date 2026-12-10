#ifndef __SAFE_C__
#    undef __counted_by
#    undef __counted_by_or_null
#    undef __unsafe
#    undef __unsafe_forge_bidi_indexable
#    undef __unsafe_forge_null_terminated
#    undef _Nullable
#    undef _Static
#    define __counted_by(N)
#    define __counted_by_or_null(N)
#    define __unsafe
#    define __unsafe_forge_bidi_indexable(T, P, S) ((T) (P))
#    define __unsafe_forge_null_terminated(T, P)   ((T) (P))
#    define _Nullable
#    define _Static
#endif

#if !HYDRO_INTERNAL_STRICT_C99 && (defined(__GNUC__) || defined(__clang__))
#    define HYDRO_INTERNAL_GNUC 1
#    define HYDRO_INTERNAL_ALWAYS_INLINE static inline __attribute__((always_inline))
#else
#    define HYDRO_INTERNAL_GNUC 0
#    define HYDRO_INTERNAL_ALWAYS_INLINE static inline
#endif

/* Without this, large buffers of different functions end up in the same stack frame. */
#if defined(__GNUC__) || defined(__clang__)
#    define HYDRO_INTERNAL_NOINLINE __attribute__((noinline))
#else
#    define HYDRO_INTERNAL_NOINLINE
#endif

#if HYDRO_INTERNAL_GNUC && defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#    define HYDRO_INTERNAL_LITTLE_ENDIAN 1
#else
#    define HYDRO_INTERNAL_LITTLE_ENDIAN 0
#endif

/* Inlining these is faster, but takes 5 KB more on a Cortex-M4. */
#ifdef __OPTIMIZE_SIZE__
#    define HYDRO_INTERNAL_INLINE static
#else
#    define HYDRO_INTERNAL_INLINE static inline
#endif

/* Something computed from a secret, but that is not a secret. Tests can define this. */
#ifndef HYDRO_INTERNAL_PUBLIC
#    define HYDRO_INTERNAL_PUBLIC(PTR, LEN) ((void) 0)
#endif

#define HYDRO_INTERNAL_MIN(A, B) ((A) < (B) ? (A) : (B))

#define HYDRO_INTERNAL_STATIC_ASSERT(NAME, COND) \
    typedef char hydro_internal_assert_##NAME[(COND) ? 1 : -1]

HYDRO_INTERNAL_STATIC_ASSERT(bytes, CHAR_BIT == 8);
HYDRO_INTERNAL_STATIC_ASSERT(twos_complement, (-1 & 3) == 3);
HYDRO_INTERNAL_STATIC_ASSERT(int_size, UINT_MAX == 0xffffU || UINT_MAX == 0xffffffffU);
HYDRO_INTERNAL_STATIC_ASSERT(size_t_size, SIZE_MAX <= UINT64_MAX);
/* Labels are hashed, so they have to be ASCII. */
HYDRO_INTERNAL_STATIC_ASSERT(ascii, '0' == 0x30 && '_' == 0x5f && 'a' == 0x61 && 'z' == 0x7a);

static void
hydro_internal_abort(void)
{
#if defined(HYDRO_CUSTOM_ABORT)
    __unsafe
    {
        hydro_custom_abort();
    }
#elif defined(HYDRO_ABORT)
    HYDRO_ABORT();
#else
    abort();
#endif
    for (;;) {
    }
}

#ifdef HYDRO_DEBUG_MISUSE
static int
hydro_internal_misuse(hydro_misuse code)
{
    __unsafe
    {
        hydro_debug_misuse(code);
    }
    return -1;
}

#    define HYDRO_INTERNAL_MISUSE(CODE) hydro_internal_misuse(HYDRO_MISUSE_##CODE)
#    define HYDRO_INTERNAL_MISUSE_ABORT(CODE) \
        ((void) hydro_internal_misuse(HYDRO_MISUSE_##CODE), hydro_internal_abort())
#else
#    define HYDRO_INTERNAL_MISUSE(CODE)       (-1)
#    define HYDRO_INTERNAL_MISUSE_ABORT(CODE) hydro_internal_abort()
#endif

/* Applications can use NULL for empty buffers. These never return NULL. */
static inline const uint8_t *__counted_by(len)
hydro_internal_in(const void *_Nullable p, size_t len)
{
    static const uint8_t nothing[1] = { 0 };

    if (p == NULL || len == 0) {
        return nothing;
    }
    __unsafe
    {
        return __unsafe_forge_bidi_indexable(const uint8_t *, p, len);
    }
}

static inline uint8_t *__counted_by(len)
hydro_internal_out(void *_Nullable p, size_t len)
{
    __unsafe static uint8_t nothing[1]; /* Never written to */

    if (p == NULL || len == 0) {
        return nothing;
    }
    __unsafe
    {
        return __unsafe_forge_bidi_indexable(uint8_t *, p, len);
    }
}

static inline const uint8_t *__counted_by(len)
hydro_internal_in_chars(const char *_Nullable p, size_t len)
{
    __unsafe
    {
        return hydro_internal_in(__unsafe_forge_bidi_indexable(const void *, p, len), len);
    }
}

#ifdef HYDRO_CUSTOM_MEMORY
__unsafe static inline void
hydro_internal_custom_memcpy(uint8_t *__counted_by(len) dst, const uint8_t *__counted_by(len) src,
                             size_t len)
{
    hydro_custom_memcpy(dst, src, len);
}

__unsafe static inline void
hydro_internal_custom_memmove(uint8_t *__counted_by(len) dst,
                              const uint8_t *__counted_by(len) src, size_t len)
{
    hydro_custom_memmove(dst, src, len);
}

__unsafe static inline void
hydro_internal_custom_memset(uint8_t *__counted_by(len) dst, uint8_t c, size_t len)
{
    hydro_custom_memset(dst, c, len);
}
#endif

static inline void
hydro_internal_memcpy(uint8_t *__counted_by(len) dst, const uint8_t *__counted_by(len) src,
                      size_t len)
{
    if (len == 0) {
        return;
    }
#if defined(HYDRO_CUSTOM_MEMORY)
    hydro_internal_custom_memcpy(dst, src, len);
#elif defined(HYDRO_MEMCPY)
    HYDRO_MEMCPY(dst, src, len);
#elif HYDRO_INTERNAL_HOSTED
    memcpy(dst, src, len);
#else
    size_t i;

    for (i = 0; i < len; i++) {
        dst[i] = src[i];
    }
#endif
}

static inline void
hydro_internal_memset(uint8_t *__counted_by(len) dst, uint8_t c, size_t len)
{
    if (len == 0) {
        return;
    }
#if defined(HYDRO_CUSTOM_MEMORY)
    hydro_internal_custom_memset(dst, c, len);
#elif defined(HYDRO_MEMSET)
    HYDRO_MEMSET(dst, c, len);
#elif HYDRO_INTERNAL_HOSTED
    memset(dst, c, len);
#else
    size_t i;

    for (i = 0; i < len; i++) {
        dst[i] = c;
    }
#endif
}

static inline void
hydro_internal_move(uint8_t *__counted_by(size) buf, size_t size, size_t to, size_t from,
                    size_t len)
{
    if (len == 0 || to == from) {
        return;
    }
    if (from > size || to > size || len > size - from || len > size - to) {
        hydro_internal_abort();
    }
#if defined(HYDRO_CUSTOM_MEMORY)
    hydro_internal_custom_memmove(buf + to, buf + from, len);
#elif defined(HYDRO_MEMMOVE)
    HYDRO_MEMMOVE(buf + to, buf + from, len);
#elif HYDRO_INTERNAL_HOSTED
    memmove(buf + to, buf + from, len);
#else
    size_t i;

    if (to < from) {
        for (i = 0; i < len; i++) {
            buf[to + i] = buf[from + i];
        }
    } else {
        for (i = len; i > 0; i--) {
            buf[to + i - 1] = buf[from + i - 1];
        }
    }
#endif
}

static inline void
hydro_internal_copy_label(uint8_t dst[8], const char label[8])
{
    int i;

    for (i = 0; i < 8; i++) {
        dst[i] = (uint8_t) label[i];
    }
}

static inline void
hydro_internal_xor(uint8_t *__counted_by(len) dst, const uint8_t *__counted_by(len) src, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) {
        dst[i] = (uint8_t) (dst[i] ^ src[i]);
    }
}

static inline void
hydro_internal_copy_lanes(uint64_t *__counted_by(count) dst,
                          const uint64_t *__counted_by(count) src, size_t count)
{
    size_t i;

    for (i = 0; i < count; i++) {
        dst[i] = src[i];
    }
}

/* Without this, compilers remove writes to memory that is never read again. */
#if HYDRO_INTERNAL_GNUC
/* CHERIoT doesn't accept a pointer or a uintptr_t here. */
#    define HYDRO_INTERNAL_KEEP(P)                                         \
        do {                                                               \
            __unsafe                                                       \
            {                                                              \
                __asm__ __volatile__("" : : "r"((size_t) (P)) : "memory"); \
            }                                                              \
        } while (0)
#endif

static HYDRO_INTERNAL_NOINLINE void
hydro_internal_wipe(uint8_t *__counted_by(len) buf, size_t len)
{
#ifdef HYDRO_INTERNAL_KEEP
    hydro_internal_memset(buf, 0, len);
    HYDRO_INTERNAL_KEEP(buf);
#else
    volatile uint8_t *volatile hidden = buf; /* The compiler can't know what this points to */
    volatile uint8_t          *p      = hidden;
    size_t                     i;

    for (i = 0; i < len; i++) {
        p[i] = 0;
    }
#endif
}

static void
hydro_internal_wipe_lanes(uint64_t *__counted_by(count) lanes, size_t count)
{
#ifdef HYDRO_INTERNAL_KEEP
    size_t i;

    for (i = 0; i < count; i++) {
        lanes[i] = 0;
    }
    HYDRO_INTERNAL_KEEP(lanes);
#else
    volatile uint64_t *volatile hidden = lanes;
    volatile uint64_t          *p      = hidden;
    size_t                      i;

    for (i = 0; i < count; i++) {
        p[i] = 0;
    }
#endif
}

#define HYDRO_INTERNAL_WIPE_OBJECT(PTR)              \
    do {                                             \
        __unsafe                                     \
        {                                            \
            hydro_memzero((PTR), sizeof *(PTR));     \
        }                                            \
    } while (0)

static inline uint32_t
hydro_internal_load32_le(const uint8_t src[4])
{
    return (uint32_t) src[0] | ((uint32_t) src[1] << 8) | ((uint32_t) src[2] << 16) |
           ((uint32_t) src[3] << 24);
}

static inline void
hydro_internal_store32_le(uint8_t dst[4], uint32_t x)
{
    dst[0] = (uint8_t) x;
    dst[1] = (uint8_t) (x >> 8);
    dst[2] = (uint8_t) (x >> 16);
    dst[3] = (uint8_t) (x >> 24);
}

static inline uint64_t
hydro_internal_load64_le(const uint8_t src[8])
{
    return (uint64_t) src[0] | ((uint64_t) src[1] << 8) | ((uint64_t) src[2] << 16) |
           ((uint64_t) src[3] << 24) | ((uint64_t) src[4] << 32) | ((uint64_t) src[5] << 40) |
           ((uint64_t) src[6] << 48) | ((uint64_t) src[7] << 56);
}

static inline void
hydro_internal_store64_le(uint8_t dst[8], uint64_t x)
{
    dst[0] = (uint8_t) x;
    dst[1] = (uint8_t) (x >> 8);
    dst[2] = (uint8_t) (x >> 16);
    dst[3] = (uint8_t) (x >> 24);
    dst[4] = (uint8_t) (x >> 32);
    dst[5] = (uint8_t) (x >> 40);
    dst[6] = (uint8_t) (x >> 48);
    dst[7] = (uint8_t) (x >> 56);
}

/*
 * Always zero, but the compiler doesn't know it.
 * Compilers recognize masks, and can replace them with branches. Making this a part of the computation hides them.
 * Read it once, before a loop, and not at every iteration.
 */
static const volatile uint32_t hydro_internal_optblocker = 0;

/* 0xffffffff if x != 0, 0 otherwise. `zero` comes from hydro_internal_optblocker. */
static inline uint32_t
hydro_internal_ct_nonzero_mask(uint32_t x, uint32_t zero)
{
    return (uint32_t) 0U - (((x | (zero - x)) >> 31) ^ zero);
}

static HYDRO_INTERNAL_NOINLINE uint32_t
hydro_internal_ct_equal(const uint8_t *__counted_by(len) a, const uint8_t *__counted_by(len) b,
                        size_t len)
{
    uint32_t d = hydro_internal_optblocker;
    size_t   i;

    for (i = 0; i < len; i++) {
        d |= (uint32_t) (a[i] ^ b[i]);
    }
    return (d - 1U) >> 31;
}

/* The result of a check is not a secret: everybody will see if it failed. */
static inline bool
hydro_internal_verdict(uint32_t ok)
{
    HYDRO_INTERNAL_PUBLIC(&ok, sizeof ok);

    return ok == 1U;
}

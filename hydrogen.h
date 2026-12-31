#ifndef HYDROGEN_H
#define HYDROGEN_H

/**
 * @file hydrogen.h
 * The API of libhydrogen v2: sessions, secret boxes, hashing, key derivation, key exchange, signatures and password hashing.
 *
 * These rules apply to every function, and the comments below don't repeat them.
 *
 * Functions that return an int return 0 on success and -1 on failure, unless their comment says otherwise.
 * After -1, don't use the outputs: what a function was setting up, like a new session, is wiped.
 * What it only updates, like the session of a decryption, is left as it was, unless its comment says otherwise.
 *
 * A mistake in a call, like a NULL pointer where there can't be one, an output length that is too short, or a wiped session, makes a function that returns an int return -1 without changing anything.
 * Functions that can't return -1 stop the program instead, with abort() or hydro_custom_abort().
 * With -DHYDRO_DEBUG_MISUSE, hydro_debug_misuse() is called first for these mistakes.
 * Every function that needs random numbers also stops the program if the generator can't get a seed: call hydro_init() at startup.
 *
 * Structures that hold a state are set up by their init function.
 * Until then, zero them with `= { 0 }`, so that a call on them fails cleanly.
 * Arrays in the declarations, like `uint8_t key[HYDRO_KEYBYTES]`, must have at least that size, and clang checks it when it can.
 * A pointer can be NULL if its length is 0, except `c`, received data, `hex` in hydro_bin2hex(), and `buf` in hydro_pad() and hydro_unpad().
 * Other pointers can only be NULL where the comment says so.
 * Buffers must not overlap, unless the comment says that one can be the other.
 *
 * Symmetric keys, like `key`, `psk` and `master_key`, have HYDRO_KEYBYTES bytes: a 5-byte header, with the suite ID and a key ID, then 32 secret bytes.
 * The header is part of the key.
 * Public and secret keys, signatures, boxes, password records, session headers and the first packet of a handshake start with a header too.
 * Functions whose name ends with `_keyring` take several keys, one after the other in a single array, and try those whose header matches, in order, until one works.
 * Their `*_count` is a number of keys, at least 1, and not a number of bytes.
 *
 * `ctx` is not a string, but always HYDRO_CONTEXTBYTES (8) characters.
 * It says what the data is for, so both sides need the same one, and the same key gives unrelated results with another one.
 *
 * Received data, like packets, headers, signatures and stored records, comes with its length.
 * Pass the length that the network or the storage reported, not the size that the data should have: a wrong length is rejected before anything changes.
 * Fixed-size inputs, like a detached tag or a public key, have no length: if they were received, check their length before the call.
 *
 * Calls can run at the same time in different threads, as long as none of them writes to something that another one uses.
 * The random number generator has a lock, but some builds have none, like strict C99 builds and some microcontrollers: there, hydro_init() and every function that uses the generator, like hydro_random_buf(), hydro_random_inject_entropy() or hydro_keygen(), must run in a single thread, unless the application provides a lock.
 * No function can be called from a signal handler.
 */


/* ------------------------------------------------------------------------ */
/** @name Build configuration
 * @{ */

/* The Safe C annotations are in the library, not here: this is plain C for every compiler. */
#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h> /* Exact-width uint8_t, uint16_t, uint32_t, uint64_t */

#if CHAR_BIT != 8
#error "libhydrogen v2 requires 8-bit bytes (CHAR_BIT == 8)"
#endif

/* Strict C99 builds use nothing but these four headers and portable code, and the application provides the entropy, the abort handler and any lock.
 * That's the case with -DHYDRO_STRICT_C99, and in freestanding builds without -DHYDRO_PLATFORM_EXTENSIONS. */
#if defined(HYDRO_STRICT_C99) || \
    ((!defined(__STDC_HOSTED__) || (__STDC_HOSTED__ == 0)) && \
     !defined(HYDRO_PLATFORM_EXTENSIONS))
#define HYDRO_INTERNAL_STRICT_C99 1
#else
#define HYDRO_INTERNAL_STRICT_C99 0
#endif

#if !defined(HYDRO_NO_PQ)
#if !defined(HYDRO_NO_UOV_EXPANDED) && (SIZE_MAX < 412198UL)
#error "Full PQ suite requires SIZE_MAX >= 412198 and >= 412,198 B objects"
#elif SIZE_MAX < 66666UL
#error "PQ suite requires SIZE_MAX >= 66666 and >= 66,666 B objects (or -DHYDRO_NO_PQ)"
#endif
#endif

#if !HYDRO_INTERNAL_STRICT_C99 && (defined(__clang__) || defined(__GNUC__))
#define HYDRO_WARN_UNUSED_RESULT __attribute__((warn_unused_result))
#else
#define HYDRO_WARN_UNUSED_RESULT
#endif

/* These make clang reject buffers that are too small, and contexts that are too long, when it can see them. */
#if !HYDRO_INTERNAL_STRICT_C99 && defined(__clang__) && !defined(__SAFE_C__)
#define HYDRO_INTERNAL_REJECT_IF(COND, TEXT)             \
    _Pragma("clang diagnostic push")                     \
    _Pragma("clang diagnostic ignored \"-Wgcc-compat\"") \
    __attribute__((diagnose_if(COND, TEXT, "error")))    \
    _Pragma("clang diagnostic pop")

#define HYDRO_CHECK_SIZE(P, N) \
    HYDRO_INTERNAL_REJECT_IF(__builtin_object_size(P, 1) < (N), "`" #P "` needs " #N " bytes")

/* The same for lists, where P can be the first row of a table. */
#define HYDRO_CHECK_LIST(P, N) \
    HYDRO_INTERNAL_REJECT_IF(__builtin_object_size(P, 0) < (N), "`" #P "` needs " #N " bytes")

#define HYDRO_CHECK_CTX                                                            \
    HYDRO_INTERNAL_REJECT_IF(__builtin_object_size(ctx, 1) < HYDRO_CONTEXTBYTES || \
                                 __builtin_strlen(ctx) > HYDRO_CONTEXTBYTES,       \
                             "the context must have 8 characters")
#else
#define HYDRO_CHECK_SIZE(P, N)
#define HYDRO_CHECK_LIST(P, N)
#define HYDRO_CHECK_CTX
#endif

#if defined(HYDRO_CUSTOM_RANDOM) && defined(HYDRO_NO_PLATFORM_TRNG)
#error "HYDRO_CUSTOM_RANDOM and HYDRO_NO_PLATFORM_TRNG are mutually exclusive"
#endif

#if HYDRO_INTERNAL_STRICT_C99 && !defined(HYDRO_CUSTOM_RANDOM) && !defined(HYDRO_NO_PLATFORM_TRNG)
#error "Strict C99 builds have no platform RNG: build with -DHYDRO_CUSTOM_RANDOM or -DHYDRO_NO_PLATFORM_TRNG"
#endif

#if defined(HYDRO_CUSTOM_ABORT) && defined(HYDRO_ABORT)
#error "HYDRO_CUSTOM_ABORT and HYDRO_ABORT are mutually exclusive"
#endif

#if (HYDRO_INTERNAL_STRICT_C99 || !defined(__STDC_HOSTED__) || (__STDC_HOSTED__ == 0)) && \
    !defined(HYDRO_CUSTOM_ABORT) && !defined(HYDRO_ABORT)
#error "No abort handler: define HYDRO_ABORT() or build with -DHYDRO_CUSTOM_ABORT"
#endif

#if defined(HYDRO_RANDOM_LOCK) != defined(HYDRO_RANDOM_UNLOCK)
#error "HYDRO_RANDOM_LOCK and HYDRO_RANDOM_UNLOCK must be defined together"
#endif

#if defined(HYDRO_CUSTOM_RANDOM_LOCK) && \
    (defined(HYDRO_RANDOM_LOCK) || defined(HYDRO_RANDOM_UNLOCK))
#error "HYDRO_CUSTOM_RANDOM_LOCK and HYDRO_RANDOM_LOCK/UNLOCK are mutually exclusive"
#endif

#if defined(HYDRO_CUSTOM_RANDOM_LOCK) || defined(HYDRO_RANDOM_LOCK)
#define HYDRO_INTERNAL_HAS_CUSTOM_LOCK 1
#else
#define HYDRO_INTERNAL_HAS_CUSTOM_LOCK 0
#endif

#if defined(HYDRO_CUSTOM_MEMORY) && \
    (defined(HYDRO_MEMCPY) || defined(HYDRO_MEMMOVE) || defined(HYDRO_MEMSET))
#error "HYDRO_CUSTOM_MEMORY and HYDRO_MEMCPY/MEMMOVE/MEMSET are mutually exclusive"
#endif

/** @} */

#ifdef __cplusplus
extern "C" {
#endif


/* ------------------------------------------------------------------------ */
/** @name Functions that the application provides
 * Each of them only with the option above it.
 * Most can be macros instead: HYDRO_ABORT(), HYDRO_RANDOM_LOCK() and HYDRO_RANDOM_UNLOCK(), HYDRO_MEMCPY(), HYDRO_MEMMOVE() and HYDRO_MEMSET().
 * They run on the thread that called the library, so they must be thread-safe if several threads use it.
 * @{ */

#define HYDRO_SEEDBYTES 32 /**< Size of the seeds of key generation and of the random number generator */

#ifdef HYDRO_CUSTOM_ABORT

/**
 * Stops the program, and must never return.
 *
 * It's called after a mistake that a function can't report with -1, and when the random number generator can't get a seed outside hydro_init().
 * Builds without a C library need it, or HYDRO_ABORT().
 */
void  hydro_custom_abort(void);
#endif

#ifdef HYDRO_CUSTOM_RANDOM

/**
 * Fills `seed` with 32 bytes from a good entropy source.
 *
 * It's called when the random number generator needs a seed, like in hydro_init() and hydro_random_reseed().
 * A seed made of zeros is refused, even if this returns 0.
 *
 * @return 0 on success, and anything else on failure.
 */
int   hydro_random_custom_fill(uint8_t seed[HYDRO_SEEDBYTES])
    HYDRO_CHECK_SIZE(seed, HYDRO_SEEDBYTES);
#endif

#ifdef HYDRO_CUSTOM_RANDOM_LOCK

/**
 * Locks the random number generator, instead of the lock of the platform, or where there is none.
 *
 * On POSIX systems, thread cancellation must stay disabled while the lock is held.
 * For interrupt handlers that need random numbers, the lock must mask their interrupts, and also work across cores, and hydro_init() must succeed before they are enabled.
 */
void  hydro_random_custom_lock(void);

/**
 * Unlocks what hydro_random_custom_lock() locked.
 */
void  hydro_random_custom_unlock(void);
#endif

#ifdef HYDRO_CUSTOM_MEMORY

/**
 * Used instead of memcpy(), and must do the same.
 *
 * The three memory hooks replace the functions of the C library, or the byte loops of strict C99 builds.
 * Compilers can still call memcpy() and memset() for structure copies and loops, so these have to exist anyway.
 */
void *hydro_custom_memcpy(void *dst, const void *src, size_t n);

/**
 * Used instead of memmove(), and must do the same.
 */
void *hydro_custom_memmove(void *dst, const void *src, size_t n);

/**
 * Used instead of memset(), and must do the same.
 */
void *hydro_custom_memset(void *dst, int c, size_t n);
#endif

#ifdef HYDRO_DEBUG_MISUSE

/**
 * The kinds of mistakes that hydro_debug_misuse() reports.
 */
typedef enum hydro_misuse {
    HYDRO_MISUSE_BAD_ARGUMENT = 1, /**< NULL pointer, invalid role, zero count or limit */
    HYDRO_MISUSE_BAD_LENGTH   = 2, /**< Invalid output length, buffer too small, or length too large */
    HYDRO_MISUSE_BAD_STATE    = 3  /**< Not initialized, no key, already used, or wrong step of a handshake */
} hydro_misuse;

/**
 * Called when the program makes a mistake, so it can stop the program.
 *
 * If it returns, the function fails or aborts.
 * The size and the content of what was received or stored are never a reason for a call, and this includes messages that don't fit in the output buffer.
 * It must not use the library.
 */
void  hydro_debug_misuse(hydro_misuse code);
#endif

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Tag length and suite
 * @{ */

/**
 * The length of every tag: 32 bytes by default, or 8, 16 or 24 with -DHYDRO_TAGBYTES=n.
 *
 * Each length is a different suite, and builds with different lengths can't read each other's keys, signatures or messages.
 * HYDRO_SUITE_ID is the first byte of the keys and headers of the suite.
 * Shorter tags are for radio links where every byte counts, and they protect less.
 * Build the program and the library with the same value: if they differ, a program that calls hydro_init() doesn't link.
 */
#if !defined(HYDRO_TAGBYTES) || (HYDRO_TAGBYTES) == 32
#undef HYDRO_TAGBYTES
#define HYDRO_TAGBYTES              32
#define HYDRO_SUITE_ID              0x01
#define hydro_init                  hydro_init_tag32
#elif (HYDRO_TAGBYTES) == 24
#undef HYDRO_TAGBYTES
#define HYDRO_TAGBYTES              24
#define HYDRO_SUITE_ID              0x02
#define hydro_init                  hydro_init_tag24
#elif (HYDRO_TAGBYTES) == 16
#undef HYDRO_TAGBYTES
#define HYDRO_TAGBYTES              16
#define HYDRO_SUITE_ID              0x03
#define hydro_init                  hydro_init_tag16
#elif (HYDRO_TAGBYTES) == 8
#undef HYDRO_TAGBYTES
#define HYDRO_TAGBYTES              8
#define HYDRO_SUITE_ID              0x04
#define hydro_init                  hydro_init_tag8
#else
#error "HYDRO_TAGBYTES must be 8, 16, 24 or 32"
#endif

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Contexts, keys and key headers
 * @{ */

/**
 * The length of a context.
 *
 * Contexts are not strings: the library always reads 8 characters.
 * Declare them like this. Shorter names are filled with zeros, and compilers complain if a name doesn't fit:
 *
 *     static const char CONTEXT[HYDRO_CONTEXTBYTES + 1] = "my_app";
 */
#define HYDRO_CONTEXTBYTES          8

#define HYDRO_HEADERBYTES           5 /**< The suite ID, then a 4-byte key ID */
#define HYDRO_KEYBYTES              (HYDRO_HEADERBYTES + 32) /**< A symmetric key: 37 bytes */
#define HYDRO_KEY_ID_ANONYMOUS      0U /**< A key ID that doesn't say which key it is, so packets can't be linked by it */

/**
 * Makes a key for every function that takes a `key`, a `psk` or a `master_key`.
 *
 * Its key ID is random, and never 0.
 */
void     hydro_keygen(uint8_t key[HYDRO_KEYBYTES])
    HYDRO_CHECK_SIZE(key, HYDRO_KEYBYTES);

/**
 * Like hydro_keygen(), but the same `seed` always gives the same key.
 *
 * `seed` must be random and secret.
 */
void     hydro_keygen_deterministic(uint8_t       key[HYDRO_KEYBYTES],
                                    const uint8_t seed[HYDRO_SEEDBYTES])
    HYDRO_CHECK_SIZE(key, HYDRO_KEYBYTES)
    HYDRO_CHECK_SIZE(seed, HYDRO_SEEDBYTES);

/**
 * Reads the suite ID in the header of a key, or of something that starts with one, like the first packet of a handshake.
 *
 * @return The suite ID. Keys and packets of this build have HYDRO_SUITE_ID.
 */
uint8_t  hydro_header_suite_id(const uint8_t hdr[HYDRO_HEADERBYTES])
    HYDRO_CHECK_SIZE(hdr, HYDRO_HEADERBYTES);

/**
 * Reads the key ID in a header.
 *
 * A server with several keys can use it to find the one that a packet needs.
 *
 * @return The key ID.
 */
uint32_t hydro_header_key_id(const uint8_t hdr[HYDRO_HEADERBYTES])
    HYDRO_CHECK_SIZE(hdr, HYDRO_HEADERBYTES);

/**
 * Changes the key ID in a header.
 *
 * Do it before a key is used or shared: the key ID is part of everything the key makes, and the other side needs the same one.
 * For key pairs, use hydro_kx_set_key_id() or hydro_sign_set_key_id(), which change both keys.
 */
void     hydro_header_set_key_id(uint8_t hdr[HYDRO_HEADERBYTES], uint32_t key_id)
    HYDRO_CHECK_SIZE(hdr, HYDRO_HEADERBYTES);

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Sessions: encrypting with a shared key
 * @{ */

#define HYDRO_SESSION_NONCEBYTES    24
#define HYDRO_SESSION_HEADERBYTES   (HYDRO_HEADERBYTES + HYDRO_SESSION_NONCEBYTES + \
                                     HYDRO_TAGBYTES) /**< What hydro_session_init() writes: 61 bytes by default */
#define HYDRO_SESSION_BINDINGBYTES  32

/**
 * A session, that goes one way: what one side encrypts, the other side decrypts.
 *
 * For both directions, split it with hydro_session_split().
 * hydro_session_init_deterministic() makes one without a key, for hashing.
 * The fields are private, and it usually takes 416 bytes.
 * There is no pointer in it, so it can be moved by copying it and wiping the original right away.
 * For a second copy, use hydro_session_clone().
 */
typedef struct hydro_session {
    uint64_t st[25];
    uint64_t squeezer[25];
    uint64_t squeeze_offset;
    uint8_t  has_squeezer;
    uint8_t  is_keyed;
    uint8_t  initialized;
    uint8_t  reserved[5];
} hydro_session;

/**
 * The two directions of a conversation, from hydro_session_split(), a handshake, or hydro_session_admit().
 *
 * Send with `tx`, and receive with `rx`. It usually takes 864 bytes.
 * With several sessions on the same socket, send the first 8 bytes of `binding` with every encrypted message, as a session ID.
 * If every byte counts, 4 bytes are enough.
 * If another session already has this ID, even a pending or an old one, wipe the new session.
 * In a handshake, a server that finds the ID doesn't reply, and a client that finds it starts a new handshake, if it still needs one.
 * Check and reserve the ID in the same operation: the server before it sends its last handshake packet, and the client before its first message.
 */
typedef struct hydro_session_pair {
    hydro_session tx;
    hydro_session rx;
    uint8_t       binding[HYDRO_SESSION_BINDINGBYTES]; /**< Identifies the session: the same on both sides, and not a secret */
} hydro_session_pair;

/**
 * Starts a session without a key, for hashing.
 *
 * hydro_session_absorb(), hydro_session_squeeze() and hydro_session_ratchet() work with it, but it can't encrypt, decrypt or be split.
 * Anyone can compute what it gives from the context and the absorbed data.
 */
void hydro_session_init_deterministic(hydro_session *session,
                                      const char     ctx[HYDRO_CONTEXTBYTES]) HYDRO_CHECK_CTX;

/**
 * Starts a session from a key that is used only once, like a random key for each file.
 *
 * There is no nonce: the same key and context always give the same session, so every session needs a new key.
 * To use a key several times, see hydro_session_init().
 *
 * @return -1 if `key` is from another suite.
 */
int  hydro_session_init_key(hydro_session *session,
                            const char     ctx[HYDRO_CONTEXTBYTES],
                            const uint8_t  key[HYDRO_KEYBYTES])
    HYDRO_CHECK_SIZE(key, HYDRO_KEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Starts a session with a random nonce, so a key can start any number of them.
 *
 * Send `header_out` before the first message: the other side passes it to hydro_session_open().
 *
 * @return -1 if `key` is from another suite.
 */
int  hydro_session_init(hydro_session *session,
                        uint8_t        header_out[HYDRO_SESSION_HEADERBYTES],
                        const char     ctx[HYDRO_CONTEXTBYTES],
                        const uint8_t  key[HYDRO_KEYBYTES])
    HYDRO_CHECK_SIZE(header_out, HYDRO_SESSION_HEADERBYTES)
    HYDRO_CHECK_SIZE(key, HYDRO_KEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Starts the other side of a session from the header of hydro_session_init().
 *
 * This checks that the header was made with the same context and key, but it can be an old one.
 * So a header alone must not replace a session in use, or reset a replay window: that needs another way to know that it's new.
 * `header_in_len` must be HYDRO_SESSION_HEADERBYTES.
 *
 * @return -1 if the header isn't authentic, or is for another key.
 */
int  hydro_session_open(hydro_session *session,
                        const uint8_t *header_in,
                        size_t         header_in_len,
                        const char     ctx[HYDRO_CONTEXTBYTES],
                        const uint8_t  key[HYDRO_KEYBYTES])
    HYDRO_CHECK_SIZE(key, HYDRO_KEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Like hydro_session_open(), with several keys.
 *
 * @return -1 if no key opens the header.
 */
int  hydro_session_open_keyring(hydro_session *session,
                                const uint8_t *header_in,
                                size_t         header_in_len,
                                const char     ctx[HYDRO_CONTEXTBYTES],
                                const uint8_t *keys,
                                size_t         key_count)
    HYDRO_CHECK_LIST(keys, key_count * HYDRO_KEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Starts a session with a nonce that the application manages, like a boot counter that is saved before it's used.
 *
 * Both sides pass the same nonce, and the same key, context and nonce always give the same session, so never use a nonce twice with a key.
 * `nonce` can have any length.
 *
 * @return -1 if `key` is from another suite.
 */
int  hydro_session_init_with_nonce(hydro_session *session,
                                   const char     ctx[HYDRO_CONTEXTBYTES],
                                   const uint8_t  key[HYDRO_KEYBYTES],
                                   const void    *nonce,
                                   size_t         nonce_len)
    HYDRO_CHECK_SIZE(key, HYDRO_KEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Ordered messages
 * @{ */

/**
 * Encrypts `m` into `c`, as the next message of the session.
 *
 * Messages have to be received in order, and each of them also authenticates the previous ones.
 * That's not enough to notice that the end of a file is missing: use hydro_session_encrypt_final() for the last message.
 * For large data, use messages of 64 KiB: larger ones make little difference, and smaller ones can be slower.
 * `c` gets the encrypted message, then its tag: HYDRO_TAGBYTES more bytes than `m`, and `c_maxlen` is the size of `c`.
 * `ad` is optional data that is authenticated with the message, but not encrypted or sent: the receiver must pass the same.
 * An empty message only authenticates `ad`.
 * `c` can be `m`.
 *
 * @return -1 only for a mistake in the call, like a `c_maxlen` that is too small.
 */
int hydro_session_encrypt(hydro_session *session,
                          uint8_t       *c,
                          size_t         c_maxlen,
                          const void    *m,
                          size_t         mlen,
                          const void    *ad,
                          size_t         adlen)
    HYDRO_CHECK_SIZE(c, c_maxlen)
    HYDRO_CHECK_SIZE(c, mlen + HYDRO_TAGBYTES)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Decrypts the next message of the session from `c` into `m`.
 *
 * The message has `clen` - HYDRO_TAGBYTES bytes, and `m_maxlen` is the size of `m`.
 * If `m` is too small, or if `c` is too short, nothing is written.
 * If the message isn't authentic, `m` gets zeros instead of it, and the rest of the buffer doesn't change.
 * In both cases, the session doesn't change, so the right message can still be decrypted.
 * `m` can be `c`, but then a message that isn't authentic is lost.
 *
 * @return -1 if the message isn't authentic, or doesn't fit in `m`.
 */
int hydro_session_decrypt(hydro_session *session,
                          void          *m,
                          size_t         m_maxlen,
                          const uint8_t *c,
                          size_t         clen,
                          const void    *ad,
                          size_t         adlen)
    HYDRO_CHECK_SIZE(m, m_maxlen)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Like hydro_session_encrypt(), with the tag in its own buffer: `buf` is encrypted in place.
 *
 * @return -1 only for a mistake in the call.
 */
int hydro_session_encrypt_detached(hydro_session *session,
                                   void          *buf,
                                   size_t         buf_len,
                                   uint8_t        tag[HYDRO_TAGBYTES],
                                   const void    *ad,
                                   size_t         adlen)
    HYDRO_CHECK_SIZE(tag, HYDRO_TAGBYTES)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Like hydro_session_decrypt(), with the tag in its own buffer: `buf` is decrypted in place.
 *
 * If the message isn't authentic, `buf` gets zeros, and the session doesn't change.
 *
 * @return -1 if the message isn't authentic.
 */
int hydro_session_decrypt_detached(hydro_session *session,
                                   void          *buf,
                                   size_t         buf_len,
                                   const uint8_t  tag[HYDRO_TAGBYTES],
                                   const void    *ad,
                                   size_t         adlen)
    HYDRO_CHECK_SIZE(tag, HYDRO_TAGBYTES)
    HYDRO_WARN_UNUSED_RESULT;

/** @} */


/* ------------------------------------------------------------------------ */
/** @name The last message of a stream
 * @{ */

/**
 * Like hydro_session_encrypt(), for the last message of a stream. It can be empty.
 *
 * Only hydro_session_decrypt_final() accepts it.
 * This ends the stream, but not the session, that can be used for another one.
 * Call hydro_session_wipe() when it's not needed any more.
 *
 * @return -1 only for a mistake in the call.
 */
int hydro_session_encrypt_final(hydro_session *session,
                                uint8_t       *c,
                                size_t         c_maxlen,
                                const void    *m,
                                size_t         mlen,
                                const void    *ad,
                                size_t         adlen)
    HYDRO_CHECK_SIZE(c, c_maxlen)
    HYDRO_CHECK_SIZE(c, mlen + HYDRO_TAGBYTES)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Like hydro_session_decrypt(), for the last message of a stream.
 *
 * Accept a file only if this succeeds: it rejects ordinary messages.
 * This ends the stream, but not the session: call hydro_session_wipe() when it's not needed any more.
 *
 * @return -1 if the message isn't authentic, isn't the last one, or doesn't fit in `m`.
 */
int hydro_session_decrypt_final(hydro_session *session,
                                void          *m,
                                size_t         m_maxlen,
                                const uint8_t *c,
                                size_t         clen,
                                const void    *ad,
                                size_t         adlen)
    HYDRO_CHECK_SIZE(m, m_maxlen)
    HYDRO_WARN_UNUSED_RESULT;

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Messages in any order
 * @{ */

/**
 * Encrypts `m` into `c`, as message number `msg_id`, without changing the session.
 *
 * Every message needs a different `msg_id`, even across copies of the session.
 * `msg_id` isn't in `c`: the application sends it with the message.
 * Threads can share the session, but not while something changes it, like hydro_session_ratchet().
 * The rest is like hydro_session_encrypt().
 *
 * @return -1 only for a mistake in the call.
 */
int hydro_session_encrypt_at(const hydro_session *session,
                             uint8_t             *c,
                             size_t               c_maxlen,
                             const void          *m,
                             size_t               mlen,
                             uint64_t             msg_id,
                             const void          *ad,
                             size_t               adlen)
    HYDRO_CHECK_SIZE(c, c_maxlen)
    HYDRO_CHECK_SIZE(c, mlen + HYDRO_TAGBYTES)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Decrypts message number `msg_id` from `c` into `m`, without changing the session.
 *
 * A message can be decrypted several times: use hydro_replay_accept() or hydro_session_decrypt_at_window() to prevent that.
 * The rest is like hydro_session_decrypt().
 *
 * @return -1 if the message isn't authentic, or doesn't fit in `m`.
 */
int hydro_session_decrypt_at(const hydro_session *session,
                             void                *m,
                             size_t               m_maxlen,
                             const uint8_t       *c,
                             size_t               clen,
                             uint64_t             msg_id,
                             const void          *ad,
                             size_t               adlen)
    HYDRO_CHECK_SIZE(m, m_maxlen)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Like hydro_session_encrypt_at(), with the tag in its own buffer: `buf` is encrypted in place.
 *
 * @return -1 only for a mistake in the call.
 */
int hydro_session_encrypt_detached_at(const hydro_session *session,
                                      void                *buf,
                                      size_t               buf_len,
                                      uint8_t              tag[HYDRO_TAGBYTES],
                                      uint64_t             msg_id,
                                      const void          *ad,
                                      size_t               adlen)
    HYDRO_CHECK_SIZE(tag, HYDRO_TAGBYTES)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Like hydro_session_decrypt_at(), with the tag in its own buffer: `buf` is decrypted in place.
 *
 * If the message isn't authentic, `buf` gets zeros.
 *
 * @return -1 if the message isn't authentic.
 */
int hydro_session_decrypt_detached_at(const hydro_session *session,
                                      void                *buf,
                                      size_t               buf_len,
                                      const uint8_t        tag[HYDRO_TAGBYTES],
                                      uint64_t             msg_id,
                                      const void          *ad,
                                      size_t               adlen)
    HYDRO_CHECK_SIZE(tag, HYDRO_TAGBYTES)
    HYDRO_WARN_UNUSED_RESULT;

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Absorbing data and squeezing bytes
 * @{ */

/**
 * Mixes `data` into the session: everything that comes after depends on it.
 *
 * Both sides have to absorb the same data at the same point.
 */
void hydro_session_absorb(hydro_session *session,
                          const void    *data,
                          size_t         data_len);

/**
 * Fills `out` with bytes that depend on everything before.
 *
 * Use it for a value to bind the session to something else, or for a hash with hydro_session_init_deterministic().
 * Each call continues where the previous one stopped, until the session changes, like after an ordered message, hydro_session_absorb() or hydro_session_ratchet().
 * Don't publish what it gives after a message: someone who later gets a copy of the session could use it to decrypt older messages.
 *
 * @return -1 only for a mistake in the call.
 */
int  hydro_session_squeeze(hydro_session *session,
                           uint8_t       *out,
                           size_t         out_len) HYDRO_WARN_UNUSED_RESULT;

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Ratchet, split, copy and wipe
 * @{ */

/**
 * Protects the messages before it from someone who later gets a copy of the session.
 *
 * Messages sent or received in order change the session, so someone who later gets a copy of it can only decrypt the last of them.
 * This protects that last one too.
 * The `*_at()` functions don't change the session: until this is called, a copy decrypts all their messages.
 * The other side must do the same after the same message.
 * With `*_at()`, messages can arrive late: examples/quic_key_update.c shows what to do.
 */
void hydro_session_ratchet(hydro_session *session);

/**
 * The two sides of hydro_session_split() and hydro_session_split_pending(): one uses HYDRO_ROLE_INITIATOR, and the other one HYDRO_ROLE_RESPONDER.
 */
typedef enum hydro_role {
    HYDRO_ROLE_INITIATOR = 0,
    HYDRO_ROLE_RESPONDER = 1
} hydro_role;

/**
 * Makes a session for each direction from `session`.
 *
 * Both sides call it at the same point, with different roles.
 * `session` can still be used after that, and splitting it again gives another pair.
 * A later copy of `session` doesn't give the keys of the pair.
 * If `session` is `&pair->tx` or `&pair->rx`, the pair replaces it.
 *
 * @return -1 only for a mistake in the call, like a session without a key.
 */
int  hydro_session_split(hydro_session      *session,
                         hydro_session_pair *pair,
                         hydro_role          role) HYDRO_WARN_UNUSED_RESULT;

/**
 * Copies a session, for example to ratchet a private copy, or to give one to other threads.
 *
 * Two copies must never both send ordered messages, since they would encrypt with the same state.
 */
void hydro_session_clone(hydro_session *dst, const hydro_session *src);

/**
 * Erases a session when it's not needed any more.
 *
 * Wiping it twice is fine.
 */
void hydro_session_wipe(hydro_session *session);

/**
 * Erases a pair when it's not needed any more.
 */
void hydro_session_pair_wipe(hydro_session_pair *pair);

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Replay windows
 * @{ */

/**
 * Rejects messages that were already received, or that are too old (RFC 6479).
 *
 * With `word_count` words, that must be at least 2, a `msg_id` is too old when it's (word_count - 1) * 64 or more behind the highest one.
 * Applications can read `has_max` and `max_msg_id`, with the lock they use for hydro_replay_accept(), and the other fields are private.
 */
typedef struct hydro_replay_window {
    uint64_t *bitmap;
    size_t    word_count;
    uint64_t  max_msg_id; /**< The highest accepted `msg_id`, if `has_max` is 1 */
    uint64_t  floor_id;
    uint8_t   has_max; /**< 1 once a `msg_id` was accepted */
    uint8_t   has_floor;
    uint8_t   reserved[6];
} hydro_replay_window;

/**
 * Sets up a window that keeps track of what was received in `bitmap`, of `word_count` words.
 *
 * `win` keeps a pointer to `bitmap`, so don't move or copy it after this.
 * A copy wouldn't know what the other one has accepted.
 *
 * @return -1 only for a mistake in the call, like a `word_count` below 2.
 */
int hydro_replay_init(hydro_replay_window *win,
                      uint64_t            *bitmap,
                      size_t               word_count)
    HYDRO_CHECK_LIST(bitmap, word_count * sizeof *bitmap)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Like hydro_replay_init(), but every `msg_id` up to `floor_msg_id` is rejected, like those that could have been used before a restart.
 *
 * @return -1 only for a mistake in the call.
 */
int hydro_replay_init_floor(hydro_replay_window *win,
                            uint64_t            *bitmap,
                            size_t               word_count,
                            uint64_t             floor_msg_id)
    HYDRO_CHECK_LIST(bitmap, word_count * sizeof *bitmap)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Marks `msg_id` as received.
 *
 * Call it only for a message that was authenticated, and on -1, wipe the message and drop it.
 *
 * @return -1 if `msg_id` was already received, or is too old.
 */
int hydro_replay_accept(hydro_replay_window *win,
                        uint64_t             msg_id) HYDRO_WARN_UNUSED_RESULT;

/**
 * Decrypts a message like hydro_session_decrypt_at(), and marks it as received in `win`.
 *
 * This is for a single thread, or with a lock.
 * If the message isn't authentic, or `win` rejects its `msg_id`, `m` gets zeros instead of it, and `win` doesn't change.
 *
 * @return -1 if the message isn't authentic, doesn't fit in `m`, or `win` rejects its `msg_id`.
 */
int hydro_session_decrypt_at_window(const hydro_session *session,
                                    hydro_replay_window *win,
                                    void                *m,
                                    size_t               m_maxlen,
                                    const uint8_t       *c,
                                    size_t               clen,
                                    uint64_t             msg_id,
                                    const void          *ad,
                                    size_t               adlen)
    HYDRO_CHECK_SIZE(m, m_maxlen)
    HYDRO_WARN_UNUSED_RESULT;

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Secret boxes: messages encrypted on their own
 * @{ */

#define HYDRO_SECRETBOX_HEADERBYTES (HYDRO_HEADERBYTES + HYDRO_SESSION_NONCEBYTES + \
                                     HYDRO_TAGBYTES) /**< Added to every box: 61 bytes by default */

/**
 * Encrypts `m` into a box in `c`, with a random nonce, so a key can make any number of boxes.
 *
 * `c` gets HYDRO_SECRETBOX_HEADERBYTES more bytes than `m`, and it can be `m` if `c_maxlen` has room for them.
 * `msg_id` isn't in the box, and the same one is needed to decrypt it, so it can tie a box to something, like the record it's stored in.
 *
 * @return -1 only for a mistake in the call, like a `c_maxlen` that is too small, or a key from another suite.
 */
int hydro_secretbox_encrypt(uint8_t       *c,
                            size_t         c_maxlen,
                            const void    *m,
                            size_t         mlen,
                            uint64_t       msg_id,
                            const char     ctx[HYDRO_CONTEXTBYTES],
                            const uint8_t  key[HYDRO_KEYBYTES])
    HYDRO_CHECK_SIZE(c, c_maxlen)
    HYDRO_CHECK_SIZE(key, HYDRO_KEYBYTES)
    HYDRO_CHECK_SIZE(c, mlen + HYDRO_SECRETBOX_HEADERBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Decrypts a box from `c` into `m`.
 *
 * The message has `clen` - HYDRO_SECRETBOX_HEADERBYTES bytes.
 * If it needs a fixed size, like a key, check that too.
 * `m` can be `c`, to decrypt in place.
 * If `m` is too small, or if `c` is too short, nothing is written.
 * If the box isn't authentic, `m` gets zeros instead of the message, and the rest of the buffer doesn't change.
 *
 * @return -1 if the box isn't authentic, is for another key, or doesn't fit in `m`.
 */
int hydro_secretbox_decrypt(void          *m,
                            size_t         m_maxlen,
                            const uint8_t *c,
                            size_t         clen,
                            uint64_t       msg_id,
                            const char     ctx[HYDRO_CONTEXTBYTES],
                            const uint8_t  key[HYDRO_KEYBYTES])
    HYDRO_CHECK_SIZE(m, m_maxlen)
    HYDRO_CHECK_SIZE(key, HYDRO_KEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Like hydro_secretbox_decrypt(), with several keys.
 *
 * @return -1 if no key opens the box, or if it doesn't fit in `m`.
 */
int hydro_secretbox_decrypt_keyring(void          *m,
                                    size_t         m_maxlen,
                                    const uint8_t *c,
                                    size_t         clen,
                                    uint64_t       msg_id,
                                    const char     ctx[HYDRO_CONTEXTBYTES],
                                    const uint8_t *keys,
                                    size_t         key_count)
    HYDRO_CHECK_SIZE(m, m_maxlen)
    HYDRO_CHECK_LIST(keys, key_count * HYDRO_KEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Hashing
 * A hash can have any length from HYDRO_HASH_BYTES_MIN bytes, and a shorter hash is the start of a longer one: use another context if they must be unrelated.
 * @{ */

#define HYDRO_HASH_BYTES     32 /**< The length to use without a key, so that nobody can find two inputs with the same hash */
#define HYDRO_HASH_BYTES_MIN 16 /**< The shortest hash */

/**
 * The state of a hash computed in several steps.
 *
 * The fields are private, and it usually takes 736 bytes.
 * It can be copied to hash several inputs that start the same way: finish each copy, or erase it with hydro_memzero().
 */
typedef struct hydro_hash_state {
    uint64_t root_st[25];
    uint64_t start_cv[9];
    uint64_t chunk_st[25];
    uint8_t  root_buf[128];
    uint8_t  chunk_buf[128];
    uint16_t chunk_pos;
    uint8_t  root_buf_len;
    uint8_t  chunk_buf_len;
    uint8_t  multi_chunk;
    uint8_t  initialized;
    uint8_t  reserved[2];
} hydro_hash_state;

/**
 * Starts a hash computed in several steps.
 *
 * `key` is NULL for a plain hash, or a key from hydro_keygen() for a MAC, that only those who have the key can compute.
 * Compare MACs with hydro_equal().
 *
 * @return -1 if `key` is from another suite.
 */
int hydro_hash_init(hydro_hash_state *state,
                    const char        ctx[HYDRO_CONTEXTBYTES],
                    const uint8_t     key[HYDRO_KEYBYTES])
    HYDRO_CHECK_SIZE(key, HYDRO_KEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Adds `in` to the hash.
 *
 * @return -1 only for a mistake in the call, like a `state` that isn't set up.
 */
int hydro_hash_update(hydro_hash_state *state, const void *in, size_t in_len)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Writes the hash to `out`, and wipes `state`.
 *
 * `out_len` must be at least HYDRO_HASH_BYTES_MIN.
 *
 * @return -1 only for a mistake in the call.
 */
int hydro_hash_final(hydro_hash_state *state, uint8_t *out, size_t out_len)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Hashes `in` in one call, like hydro_hash_init(), hydro_hash_update() and hydro_hash_final().
 *
 * `key` is NULL for a plain hash, as with hydro_hash_init().
 *
 * @return -1 if `key` is from another suite.
 */
int hydro_hash_hash(uint8_t       *out,
                    size_t         out_len,
                    const void    *in,
                    size_t         in_len,
                    const char     ctx[HYDRO_CONTEXTBYTES],
                    const uint8_t  key[HYDRO_KEYBYTES])
    HYDRO_CHECK_SIZE(key, HYDRO_KEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Key derivation
 * @{ */

/**
 * Derives a subkey from a master key: each `subkey_id` and context gives an unrelated one.
 *
 * The subkey gets its own key ID, or 0 if the one of the master key is 0.
 *
 * @return -1 if `master_key` is from another suite.
 */
int hydro_kdf_derive(uint8_t       subkey[HYDRO_KEYBYTES],
                     uint64_t      subkey_id,
                     const char    ctx[HYDRO_CONTEXTBYTES],
                     const uint8_t master_key[HYDRO_KEYBYTES])
    HYDRO_CHECK_SIZE(subkey, HYDRO_KEYBYTES)
    HYDRO_CHECK_SIZE(master_key, HYDRO_KEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Like hydro_kdf_derive(), for any number of bytes.
 *
 * A shorter output is the start of a longer one with the same arguments.
 *
 * @return -1 if `master_key` is from another suite.
 */
int hydro_kdf_derive_bytes(uint8_t       *out,
                           size_t         out_len,
                           uint64_t       subkey_id,
                           const char     ctx[HYDRO_CONTEXTBYTES],
                           const uint8_t  master_key[HYDRO_KEYBYTES])
    HYDRO_CHECK_SIZE(master_key, HYDRO_KEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Pending sessions: a server waiting for the client
 * @{ */

/**
 * What a server has after a handshake, until a first message from the client is admitted.
 *
 * It can only receive, it must not be copied, and it usually takes 496 bytes.
 * Threads must not use the same one at the same time.
 * If the client already has a session, the new one replaces it when it's admitted, not before. Then wipe the older pending sessions of that client.
 * Before removing or moving keys in the `peer_pks` given to hydro_kx_kk_2_keyring(), wipe the pending sessions made with it.
 */
typedef struct hydro_session_pending {
    hydro_session rx;
    uint8_t       tx_key[32];
    uint8_t       binding[HYDRO_SESSION_BINDINGBYTES]; /**< Same as in the pair, and the only field that isn't private */
    uint8_t       peer_found;
    uint8_t       role;
    uint8_t       reserved[6];
    size_t        peer_index;
} hydro_session_pending;

/**
 * Like hydro_session_split(), for a server that must wait for a first message from the client before it can send.
 *
 * It's for a server that answers with hydro_kem_encaps().
 * Admitting a message only proves that the client is there now if `session` has fresh randomness from the server, as with hydro_kem_encaps().
 * Otherwise, a copy of an old first message is admitted too.
 *
 * @return -1 only for a mistake in the call, like a session without a key.
 */
int  hydro_session_split_pending(hydro_session         *session,
                                 hydro_session_pending *pending,
                                 hydro_role             role) HYDRO_WARN_UNUSED_RESULT;

/**
 * Decrypts the first message from the client, received in order, and makes the pair if it's authentic.
 *
 * Then the message is in `m`, `pending` can't be used any more, and the next messages go to `pair->rx`.
 * On -1, drop the message and keep waiting: `pending` doesn't change, and if the message isn't authentic, `m` gets zeros like with hydro_session_decrypt().
 * `m` can be `c`, and `peer_index_out` may be NULL.
 * `*peer_index_out` gets the index of the client in `peer_pks` with hydro_kx_kk_2_keyring(), 0 with hydro_kx_kk_2(), and SIZE_MAX with the other handshakes.
 *
 * @return -1 if the message isn't authentic, doesn't fit in `m`, or comes from a client that hydro_kx_kk_2_keyring() didn't know.
 */
int  hydro_session_admit(hydro_session_pending *pending,
                         hydro_session_pair    *pair,
                         size_t                *peer_index_out,
                         void                  *m,
                         size_t                 m_maxlen,
                         const uint8_t         *c,
                         size_t                 clen,
                         const void            *ad,
                         size_t                 adlen)
    HYDRO_CHECK_SIZE(m, m_maxlen)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Like hydro_session_admit(), for messages received in any order.
 *
 * `win` must be a new window, to keep using with the pair after this.
 * Its bitmap can't be the one of another window.
 *
 * @return -1 like hydro_session_admit(), and also if `win` rejects `msg_id`.
 */
int  hydro_session_admit_at(hydro_session_pending *pending,
                            hydro_session_pair    *pair,
                            size_t                *peer_index_out,
                            hydro_replay_window   *win,
                            void                  *m,
                            size_t                 m_maxlen,
                            const uint8_t         *c,
                            size_t                 clen,
                            uint64_t               msg_id,
                            const void            *ad,
                            size_t                 adlen)
    HYDRO_CHECK_SIZE(m, m_maxlen)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Erases a pending session.
 *
 * The library has no clock: call it when the deadline of the handshake passes, or when the client isn't accepted.
 * Anyone can make a server create pending sessions, so limit how many it keeps.
 */
void hydro_session_pending_wipe(hydro_session_pending *pending);

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Key exchange keys
 * Builds with -DHYDRO_NO_PQ leave them out, with the key exchange and the signatures.
 * @{ */

#ifndef HYDRO_NO_PQ
#define HYDRO_KX_PUBLICKEYBYTES (HYDRO_HEADERBYTES + 1184) /**< 1,189 bytes */
#define HYDRO_KX_SECRETKEYBYTES (HYDRO_HEADERBYTES + 64)   /**<    69 bytes */

/**
 * A secret key for key exchange.
 *
 * It's a structure, so that compilers complain about a signing key, or plain bytes, where one is expected.
 * To save it, copy the HYDRO_KX_SECRETKEYBYTES bytes of `bytes`, not the whole structure.
 */
typedef struct hydro_kx_secret_key {
    uint8_t bytes[HYDRO_KX_SECRETKEYBYTES]; /**< The header, then 64 secret bytes */
} hydro_kx_secret_key;

/**
 * A key pair for key exchange.
 *
 * To save it, copy `pk` and `sk.bytes`, not the whole structure.
 * To check a pair that comes from somewhere else, rebuild it from `sk` with hydro_kx_sk_to_keypair(), and compare the public keys.
 */
typedef struct hydro_kx_keypair {
    uint8_t             pk[HYDRO_KX_PUBLICKEYBYTES]; /**< The header, then an ML-KEM-768 public key */
    hydro_kx_secret_key sk;
} hydro_kx_keypair;

/**
 * Changes the key ID of both keys, before the public key is shared.
 *
 * hydro_kx_kk_2_keyring() needs a different key ID for each client, and not 0: random ones can be the same in large fleets, so set them with this.
 */
void hydro_kx_set_key_id(hydro_kx_keypair *kp, uint32_t key_id);

/**
 * Checks that `pk` is a well-formed public key of this suite, without drawing random numbers.
 *
 * Use it to check a key before you enroll it.
 *
 * @return -1 if `pk` isn't a valid public key, or if `pk_len` isn't HYDRO_KX_PUBLICKEYBYTES.
 */
int  hydro_kx_pk_validate(const uint8_t *pk, size_t pk_len) HYDRO_WARN_UNUSED_RESULT;
#endif /* !HYDRO_NO_PQ */

/** @} */


/* ------------------------------------------------------------------------ */
/** @name One-way key exchange (KEM)
 * @{ */

#ifndef HYDRO_NO_PQ
#define HYDRO_KEM_PACKETBYTES (HYDRO_HEADERBYTES + 1088) /**< 1,093 bytes */

/**
 * Starts a session with the owner of `peer_pk`, and writes the packet that hydro_kem_decaps() opens.
 *
 * Both sides get the same session, which goes one way, like any session.
 * Nothing is authenticated: the sender can be anyone, the packet can be a copy, and a packet that was changed can still give 0, with a session that decrypts nothing.
 * Old messages can be decrypted if the secret key leaks.
 * For more, use a handshake, or sign `ctx`, `peer_pk` and the packet together, and check that signature before calling hydro_kem_decaps().
 *
 * @return -1 if `peer_pk` isn't a valid public key of this suite.
 */
int hydro_kem_encaps(hydro_session *session,
                     uint8_t        packet[HYDRO_KEM_PACKETBYTES],
                     const char     ctx[HYDRO_CONTEXTBYTES],
                     const uint8_t  peer_pk[HYDRO_KX_PUBLICKEYBYTES])
    HYDRO_CHECK_SIZE(packet, HYDRO_KEM_PACKETBYTES)
    HYDRO_CHECK_SIZE(peer_pk, HYDRO_KX_PUBLICKEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Opens a packet of hydro_kem_encaps() with the key pair `kp`, and starts the same session.
 *
 * A `packet_len` other than HYDRO_KEM_PACKETBYTES is rejected.
 *
 * @warning 0 doesn't mean that the packet is authentic: see hydro_kem_encaps().
 * @return -1 if `kp` isn't a valid key pair, or the header of the packet isn't the one of `kp`.
 */
int hydro_kem_decaps(hydro_session          *session,
                     const uint8_t          *packet,
                     size_t                  packet_len,
                     const char              ctx[HYDRO_CONTEXTBYTES],
                     const hydro_kx_keypair *kp)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;
#endif /* !HYDRO_NO_PQ */

/** @} */

#ifndef HYDRO_NO_PQ


/* ------------------------------------------------------------------------ */
/** @name Handshakes
 * The client calls the steps _1, _3 and _5, and the server the steps _2 and _4.
 * Each step but the last one writes a packet for the other side, which passes it to its next step.
 * `ctx`, and the `psk` if there is one, must be the same on both sides, and a `psk` is a key from hydro_keygen().
 * Packets of more than 1,280 bytes may have to be sent in pieces over UDP.
 * @{ */

#define HYDRO_KX_N_PACKET1BYTES  (1093 + HYDRO_TAGBYTES)

#define HYDRO_KX_NK_PACKET1BYTES (2277 + HYDRO_TAGBYTES)
#define HYDRO_KX_NK_PACKET2BYTES (1088 + HYDRO_TAGBYTES)

#define HYDRO_KX_KK_PACKET1BYTES (2281 + HYDRO_TAGBYTES)
#define HYDRO_KX_KK_PACKET2BYTES (2176 + HYDRO_TAGBYTES)

#define HYDRO_KX_XX_PACKET1BYTES (1189 + HYDRO_TAGBYTES)
#define HYDRO_KX_XX_PACKET2BYTES (2277 + HYDRO_TAGBYTES)
#define HYDRO_KX_XX_PACKET3BYTES (2277 + HYDRO_TAGBYTES)
#define HYDRO_KX_XX_PACKET4BYTES (1088 + HYDRO_TAGBYTES)

#define HYDRO_KX_NN_PACKET1BYTES (1189 + HYDRO_TAGBYTES)
#define HYDRO_KX_NN_PACKET2BYTES (1088 + HYDRO_TAGBYTES)

/**
 * What a side keeps between the steps of a handshake.
 *
 * The first step of a side sets it up, and the step that ends the handshake wipes it.
 * It's for a single handshake, it must not be copied, and it usually takes 520 bytes. The fields are private.
 * Until a reply is accepted, the client sends the same packet 1 again, without calling the first step again, and when its deadline passes, it wipes `state` with hydro_kx_state_wipe().
 * A packet with the wrong length changes nothing, and can be dropped.
 * For the other errors, each step says what happens to `state`.
 */
typedef struct hydro_kx_state {
    hydro_session       hs;
    hydro_kx_secret_key eph_sk;
    uint8_t             peer_pk_hash[32];
    uint8_t             step;
} hydro_kx_state;

/**
 * Makes a key pair for key exchange.
 *
 * Its key ID is random, and never 0.
 */
void hydro_kx_keygen(hydro_kx_keypair *static_kp);

/**
 * Like hydro_kx_keygen(), but the same `seed` always gives the same key pair.
 *
 * `seed` must be random and secret.
 */
void hydro_kx_keygen_deterministic(hydro_kx_keypair *static_kp,
                                   const uint8_t     seed[HYDRO_SEEDBYTES])
    HYDRO_CHECK_SIZE(seed, HYDRO_SEEDBYTES);

/**
 * Rebuilds a key pair from a saved secret key.
 *
 * `sk` can be `&kp->sk`.
 * It only checks the header, and can't tell a key exchange key from other bytes, so save secret keys of different kinds apart.
 * If the key is rejected, `*kp` is wiped, even if `sk` was in it.
 *
 * @return -1 if `sk` is from another suite.
 */
int  hydro_kx_sk_to_keypair(hydro_kx_keypair          *kp,
                            const hydro_kx_secret_key *sk) HYDRO_WARN_UNUSED_RESULT;

/**
 * Erases the state of a handshake that won't finish, like after its deadline, or when the key of the other side isn't accepted.
 */
void hydro_kx_state_wipe(hydro_kx_state *state);

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Handshake N: one packet, to a known receiver
 * @{ */

/**
 * Writes the only packet of N, and starts a session to send messages to the owner of `peer_static_pk`.
 *
 * The receiver gets a session to receive them with hydro_kx_n_2().
 * Anyone can send a copy of the packet later, and without a `psk`, the sender can be anyone.
 * Old messages can be decrypted if the secret key of the receiver leaks, and the `psk` if there is one.
 * `psk` may be NULL.
 *
 * @return -1 if `peer_static_pk` or `psk` isn't a valid key of this suite.
 */
int hydro_kx_n_1(hydro_session *tx,
                 uint8_t        packet1[HYDRO_KX_N_PACKET1BYTES],
                 const char     ctx[HYDRO_CONTEXTBYTES],
                 const uint8_t  psk[HYDRO_KEYBYTES],
                 const uint8_t  peer_static_pk[HYDRO_KX_PUBLICKEYBYTES])
    HYDRO_CHECK_SIZE(packet1, HYDRO_KX_N_PACKET1BYTES)
    HYDRO_CHECK_SIZE(psk, HYDRO_KEYBYTES)
    HYDRO_CHECK_SIZE(peer_static_pk, HYDRO_KX_PUBLICKEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Reads the packet of hydro_kx_n_1(), and starts a session to receive messages from its sender.
 *
 * `psk` may be NULL, and must be the one of the sender.
 *
 * @return -1 if the packet isn't valid or isn't for `static_kp`, or if `psk` is from another suite.
 */
int hydro_kx_n_2(hydro_session          *rx,
                 const uint8_t          *packet1,
                 size_t                  packet1_len,
                 const char              ctx[HYDRO_CONTEXTBYTES],
                 const uint8_t           psk[HYDRO_KEYBYTES],
                 const hydro_kx_keypair *static_kp)
    HYDRO_CHECK_SIZE(psk, HYDRO_KEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Like hydro_kx_n_2(), with several key pairs.
 *
 * @return -1 if the packet isn't valid for any key pair.
 */
int hydro_kx_n_2_keyring(hydro_session          *rx,
                         const uint8_t          *packet1,
                         size_t                  packet1_len,
                         const char              ctx[HYDRO_CONTEXTBYTES],
                         const uint8_t           psk[HYDRO_KEYBYTES],
                         const hydro_kx_keypair *static_kps,
                         size_t                  static_kp_count)
    HYDRO_CHECK_SIZE(psk, HYDRO_KEYBYTES)
    HYDRO_CHECK_LIST(static_kps, static_kp_count * sizeof *static_kps)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Handshake NK: to a server whose key is known
 * @{ */

/**
 * Writes the first packet of NK, for a server whose public key is known.
 *
 * Without a `psk`, the client can be anyone.
 * The first packet can be a copy, so the server only gets a session when hydro_session_admit() or hydro_session_admit_at() accepts a message.
 * `psk` may be NULL.
 *
 * @return -1 if `peer_static_pk` or `psk` isn't a valid key of this suite.
 */
int hydro_kx_nk_1(hydro_kx_state *state,
                  uint8_t         packet1[HYDRO_KX_NK_PACKET1BYTES],
                  const char      ctx[HYDRO_CONTEXTBYTES],
                  const uint8_t   psk[HYDRO_KEYBYTES],
                  const uint8_t   peer_static_pk[HYDRO_KX_PUBLICKEYBYTES])
    HYDRO_CHECK_SIZE(packet1, HYDRO_KX_NK_PACKET1BYTES)
    HYDRO_CHECK_SIZE(psk, HYDRO_KEYBYTES)
    HYDRO_CHECK_SIZE(peer_static_pk, HYDRO_KX_PUBLICKEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Reads packet 1, and writes packet 2 and a pending session for the server.
 *
 * `psk` may be NULL, and must be the one of the client.
 *
 * @return -1 if packet 1 isn't valid (drop it, and keep listening), or if `psk` or `static_kp` isn't valid.
 */
int hydro_kx_nk_2(hydro_session_pending  *pending,
                  uint8_t                 packet2[HYDRO_KX_NK_PACKET2BYTES],
                  const uint8_t          *packet1,
                  size_t                  packet1_len,
                  const char              ctx[HYDRO_CONTEXTBYTES],
                  const uint8_t           psk[HYDRO_KEYBYTES],
                  const hydro_kx_keypair *static_kp)
    HYDRO_CHECK_SIZE(packet2, HYDRO_KX_NK_PACKET2BYTES)
    HYDRO_CHECK_SIZE(psk, HYDRO_KEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Like hydro_kx_nk_2(), with several key pairs.
 *
 * @return -1 if packet 1 isn't valid for any key pair.
 */
int hydro_kx_nk_2_keyring(hydro_session_pending  *pending,
                          uint8_t                 packet2[HYDRO_KX_NK_PACKET2BYTES],
                          const uint8_t          *packet1,
                          size_t                  packet1_len,
                          const char              ctx[HYDRO_CONTEXTBYTES],
                          const uint8_t           psk[HYDRO_KEYBYTES],
                          const hydro_kx_keypair *static_kps,
                          size_t                  static_kp_count)
    HYDRO_CHECK_SIZE(packet2, HYDRO_KX_NK_PACKET2BYTES)
    HYDRO_CHECK_SIZE(psk, HYDRO_KEYBYTES)
    HYDRO_CHECK_LIST(static_kps, static_kp_count * sizeof *static_kps)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Reads packet 2, and gives the client its pair.
 *
 * On 0, send a first message on `pair->tx` at once, even an empty one: the server waits for it.
 * On -1, `state` doesn't change, so you can wait for another packet.
 *
 * @return -1 if packet 2 isn't valid.
 */
int hydro_kx_nk_3(hydro_kx_state     *state,
                  hydro_session_pair *pair,
                  const uint8_t      *packet2,
                  size_t              packet2_len) HYDRO_WARN_UNUSED_RESULT;

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Handshake KK: both sides know each other's key
 * @{ */

/**
 * Writes the first packet of KK, when both sides know each other's public key.
 *
 * The server is only sure about the client when hydro_session_admit() or hydro_session_admit_at() accepts a message.
 * The client passes the same `static_kp` to both of its steps.
 *
 * @return -1 if `peer_static_pk` or `static_kp` isn't valid.
 */
int hydro_kx_kk_1(hydro_kx_state         *state,
                  uint8_t                 packet1[HYDRO_KX_KK_PACKET1BYTES],
                  const char              ctx[HYDRO_CONTEXTBYTES],
                  const uint8_t           peer_static_pk[HYDRO_KX_PUBLICKEYBYTES],
                  const hydro_kx_keypair *static_kp)
    HYDRO_CHECK_SIZE(packet1, HYDRO_KX_KK_PACKET1BYTES)
    HYDRO_CHECK_SIZE(peer_static_pk, HYDRO_KX_PUBLICKEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Reads packet 1 from the client whose public key is `peer_static_pk`, and writes packet 2 and a pending session.
 *
 * @return -1 if packet 1 isn't valid or has the key ID of another client (drop it, and keep listening), or if `peer_static_pk` or `static_kp` isn't valid.
 */
int hydro_kx_kk_2(hydro_session_pending  *pending,
                  uint8_t                 packet2[HYDRO_KX_KK_PACKET2BYTES],
                  const uint8_t          *packet1,
                  size_t                  packet1_len,
                  const char              ctx[HYDRO_CONTEXTBYTES],
                  const uint8_t           peer_static_pk[HYDRO_KX_PUBLICKEYBYTES],
                  const hydro_kx_keypair *static_kp)
    HYDRO_CHECK_SIZE(packet2, HYDRO_KX_KK_PACKET2BYTES)
    HYDRO_CHECK_SIZE(peer_static_pk, HYDRO_KX_PUBLICKEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Like hydro_kx_kk_2(), for a server that knows several clients, and with several key pairs.
 *
 * `peer_pks` has the keys of the known clients. Their key IDs must be unique, and not 0.
 * If the client is not one of them, this still returns 0 and makes a reply, but nothing will be admitted after that.
 *
 * @return -1 if packet 1 isn't valid for any key pair.
 */
int hydro_kx_kk_2_keyring(hydro_session_pending  *pending,
                          uint8_t                 packet2[HYDRO_KX_KK_PACKET2BYTES],
                          const uint8_t          *packet1,
                          size_t                  packet1_len,
                          const char              ctx[HYDRO_CONTEXTBYTES],
                          const uint8_t          *peer_pks,
                          size_t                  peer_pk_count,
                          const hydro_kx_keypair *static_kps,
                          size_t                  static_kp_count)
    HYDRO_CHECK_SIZE(packet2, HYDRO_KX_KK_PACKET2BYTES)
    HYDRO_CHECK_LIST(peer_pks, peer_pk_count * HYDRO_KX_PUBLICKEYBYTES)
    HYDRO_CHECK_LIST(static_kps, static_kp_count * sizeof *static_kps)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Reads packet 2, and gives the client its pair.
 *
 * On 0, send a first message on `pair->tx` at once, even an empty one: the server waits for it.
 * On -1, `state` doesn't change, so you can wait for another packet.
 *
 * @return -1 if packet 2 isn't valid, or `static_kp` isn't valid.
 */
int hydro_kx_kk_3(hydro_kx_state         *state,
                  hydro_session_pair     *pair,
                  const uint8_t          *packet2,
                  size_t                  packet2_len,
                  const hydro_kx_keypair *static_kp) HYDRO_WARN_UNUSED_RESULT;

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Handshake XX: the keys are sent during the handshake
 * @{ */

/**
 * Writes the first packet of XX, when the two sides don't know each other's public key yet.
 *
 * The client must check the server's key after hydro_kx_xx_3a(), before hydro_kx_xx_3b().
 * The server must check the client's key after hydro_kx_xx_4(), before sending packet 4, and if it doesn't accept it, wipe `pending` and packet 4.
 * The server is only sure about the client when hydro_session_admit() or hydro_session_admit_at() accepts a message.
 * Each side passes the same `static_kp` to both of its steps that take one.
 * If a step after hydro_kx_xx_3a() fails, except for a packet with the wrong length, or if you don't accept a public key, start again.
 * `psk` may be NULL.
 *
 * @return -1 if `psk` is from another suite.
 */
int hydro_kx_xx_1(hydro_kx_state *state,
                  uint8_t         packet1[HYDRO_KX_XX_PACKET1BYTES],
                  const char      ctx[HYDRO_CONTEXTBYTES],
                  const uint8_t   psk[HYDRO_KEYBYTES])
    HYDRO_CHECK_SIZE(packet1, HYDRO_KX_XX_PACKET1BYTES)
    HYDRO_CHECK_SIZE(psk, HYDRO_KEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Reads packet 1, and writes packet 2, with the public key of the server.
 *
 * `psk` may be NULL, and must be the one of the client.
 *
 * @return -1 if packet 1 isn't valid, or `static_kp` isn't valid.
 */
int hydro_kx_xx_2(hydro_kx_state         *state,
                  uint8_t                 packet2[HYDRO_KX_XX_PACKET2BYTES],
                  const uint8_t          *packet1,
                  size_t                  packet1_len,
                  const char              ctx[HYDRO_CONTEXTBYTES],
                  const uint8_t           psk[HYDRO_KEYBYTES],
                  const hydro_kx_keypair *static_kp)
    HYDRO_CHECK_SIZE(packet2, HYDRO_KX_XX_PACKET2BYTES)
    HYDRO_CHECK_SIZE(psk, HYDRO_KEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Reads packet 2, and gives the client the public key of the server in `peer_pk_out`.
 *
 * Check that this key is one you accept before you call hydro_kx_xx_3b().
 * On -1, `state` doesn't change, so you can wait for another packet.
 *
 * @return -1 if packet 2 isn't valid.
 */
int hydro_kx_xx_3a(hydro_kx_state *state,
                   uint8_t         peer_pk_out[HYDRO_KX_PUBLICKEYBYTES],
                   const uint8_t  *packet2,
                   size_t          packet2_len)
    HYDRO_CHECK_SIZE(peer_pk_out, HYDRO_KX_PUBLICKEYBYTES)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Writes packet 3, with the public key of the client.
 *
 * `peer_pk` is the key that hydro_kx_xx_3a() gave.
 *
 * @return -1 if `peer_pk` isn't that key, or `static_kp` isn't valid, and then `state` is wiped.
 */
int hydro_kx_xx_3b(hydro_kx_state         *state,
                   uint8_t                 packet3[HYDRO_KX_XX_PACKET3BYTES],
                   const uint8_t           peer_pk[HYDRO_KX_PUBLICKEYBYTES],
                   const hydro_kx_keypair *static_kp)
    HYDRO_CHECK_SIZE(packet3, HYDRO_KX_XX_PACKET3BYTES)
    HYDRO_CHECK_SIZE(peer_pk, HYDRO_KX_PUBLICKEYBYTES)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Reads packet 3, and writes packet 4, a pending session, and the public key of the client in `peer_pk_out`.
 *
 * Check that this key is one you accept before you send packet 4.
 *
 * @return -1 if packet 3 or `static_kp` isn't valid: then `state` is wiped, unless only the length of the packet was wrong.
 */
int hydro_kx_xx_4(hydro_kx_state         *state,
                  hydro_session_pending  *pending,
                  uint8_t                 packet4[HYDRO_KX_XX_PACKET4BYTES],
                  uint8_t                 peer_pk_out[HYDRO_KX_PUBLICKEYBYTES],
                  const uint8_t          *packet3,
                  size_t                  packet3_len,
                  const hydro_kx_keypair *static_kp)
    HYDRO_CHECK_SIZE(packet4, HYDRO_KX_XX_PACKET4BYTES)
    HYDRO_CHECK_SIZE(peer_pk_out, HYDRO_KX_PUBLICKEYBYTES)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Reads packet 4, and gives the client its pair.
 *
 * On 0, send a first message on `pair->tx` at once, even an empty one: the server waits for it.
 *
 * @return -1 if packet 4 or `static_kp` isn't valid: then `state` is wiped, unless only the length of the packet was wrong.
 */
int hydro_kx_xx_5(hydro_kx_state         *state,
                  hydro_session_pair     *pair,
                  const uint8_t          *packet4,
                  size_t                  packet4_len,
                  const hydro_kx_keypair *static_kp) HYDRO_WARN_UNUSED_RESULT;

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Handshake NN: a shared secret key, and no public keys
 * @{ */

/**
 * Writes the first packet of NN, for two sides that only have the same secret key, `psk`.
 *
 * It must be random, not a password. To make it from 32 random bytes, use hydro_keygen_deterministic().
 * If it leaks later, past messages stay secret, but anyone who has it can pretend to be either side.
 * The first packet can be a copy, so the server must wait for hydro_session_admit() or hydro_session_admit_at() to accept a message.
 *
 * @return -1 if `psk` is from another suite.
 */
int hydro_kx_nn_1(hydro_kx_state *state,
                  uint8_t         packet1[HYDRO_KX_NN_PACKET1BYTES],
                  const char      ctx[HYDRO_CONTEXTBYTES],
                  const uint8_t   psk[HYDRO_KEYBYTES])
    HYDRO_CHECK_SIZE(packet1, HYDRO_KX_NN_PACKET1BYTES)
    HYDRO_CHECK_SIZE(psk, HYDRO_KEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Reads packet 1, and writes packet 2 and a pending session for the server.
 *
 * A server with several keys can pick the one to try with hydro_header_key_id(packet1).
 * Check that `packet1_len` is HYDRO_KX_NN_PACKET1BYTES first.
 *
 * @return -1 if packet 1 isn't valid for `psk`: drop it, and keep listening.
 */
int hydro_kx_nn_2(hydro_session_pending *pending,
                  uint8_t                packet2[HYDRO_KX_NN_PACKET2BYTES],
                  const uint8_t         *packet1,
                  size_t                 packet1_len,
                  const char             ctx[HYDRO_CONTEXTBYTES],
                  const uint8_t          psk[HYDRO_KEYBYTES])
    HYDRO_CHECK_SIZE(packet2, HYDRO_KX_NN_PACKET2BYTES)
    HYDRO_CHECK_SIZE(psk, HYDRO_KEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Reads packet 2, and gives the client its pair.
 *
 * On 0, send a first message on `pair->tx` at once, even an empty one: the server waits for it.
 * On -1, `state` doesn't change, so you can wait for another packet.
 *
 * @return -1 if packet 2 isn't valid.
 */
int hydro_kx_nn_3(hydro_kx_state     *state,
                  hydro_session_pair *pair,
                  const uint8_t      *packet2,
                  size_t              packet2_len) HYDRO_WARN_UNUSED_RESULT;

/** @} */
#endif /* !HYDRO_NO_PQ */

#ifndef HYDRO_NO_PQ


/* ------------------------------------------------------------------------ */
/** @name Signature keys
 * @{ */

#define HYDRO_SIGN_BYTES          (HYDRO_HEADERBYTES + 96)         /**<    101 bytes */
#define HYDRO_SIGN_PUBLICKEYBYTES (HYDRO_HEADERBYTES + 32 + 66560) /**< 66,597 bytes */
#define HYDRO_SIGN_SECRETKEYBYTES (HYDRO_HEADERBYTES + 32 + 32)    /**<     69 bytes */

/**
 * A secret key for signing.
 *
 * It's a structure, so that compilers complain about a key exchange key, or plain bytes, where one is expected.
 * To save it, copy the HYDRO_SIGN_SECRETKEYBYTES bytes of `bytes`, not the whole structure.
 */
typedef struct hydro_sign_secret_key {
    uint8_t bytes[HYDRO_SIGN_SECRETKEYBYTES]; /**< The header, a 32-byte secret seed, then a hash of the public key */
} hydro_sign_secret_key;

/**
 * A key pair for signing.
 *
 * To save it, copy `pk` and `sk.bytes`, not the whole structure.
 * To check a pair that comes from somewhere else, rebuild it from `sk` with hydro_sign_sk_to_keypair(), and compare the public keys.
 * The public key has 65 KiB, so a key pair doesn't fit on a small stack.
 */
typedef struct hydro_sign_keypair {
    uint8_t               pk[HYDRO_SIGN_PUBLICKEYBYTES];
    hydro_sign_secret_key sk;
} hydro_sign_keypair;

/**
 * The state of a signature, or of a verification, of a message given in parts.
 *
 * The fields are private, and it usually takes 736 bytes.
 * It can be copied like hydro_hash_state.
 */
typedef struct hydro_sign_state {
    hydro_hash_state hash_st;
} hydro_sign_state;

/**
 * Makes a key pair for signing.
 *
 * Its key ID is random, and never 0.
 */
void hydro_sign_keygen(hydro_sign_keypair *kp);

/**
 * Like hydro_sign_keygen(), but the same `seed` always gives the same key pair.
 *
 * `seed` must be random and secret.
 */
void hydro_sign_keygen_deterministic(hydro_sign_keypair *kp,
                                     const uint8_t       seed[HYDRO_SEEDBYTES])
    HYDRO_CHECK_SIZE(seed, HYDRO_SEEDBYTES);

/**
 * Rebuilds a key pair from a saved secret key, and checks that they match.
 *
 * `sk` can be `&kp->sk`.
 * If the key is rejected, `*kp` is wiped, even if `sk` was in it.
 *
 * @return -1 if the bytes are not a signing key of this suite.
 */
int  hydro_sign_sk_to_keypair(hydro_sign_keypair          *kp,
                              const hydro_sign_secret_key *sk)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Changes the key ID of both keys.
 *
 * Signatures made before keep the old ID, and only verify with a public key that has it.
 */
void hydro_sign_set_key_id(hydro_sign_keypair *kp, uint32_t key_id);

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Signatures
 * @{ */

/**
 * Signs `m`, and writes the signature to `csig`.
 *
 * Signing checks its own result, and gives -1 instead of a wrong signature.
 *
 * @return -1 if `sk` is damaged or from another suite, or if signing went wrong.
 */
int  hydro_sign_create(uint8_t                      csig[HYDRO_SIGN_BYTES],
                       const void                  *m,
                       size_t                       mlen,
                       const char                   ctx[HYDRO_CONTEXTBYTES],
                       const hydro_sign_secret_key *sk)
    HYDRO_CHECK_SIZE(csig, HYDRO_SIGN_BYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Checks the signature `csig` of `m` with the public key `pk`.
 *
 * A `csig_len` other than HYDRO_SIGN_BYTES is rejected.
 *
 * @return -1 if the signature isn't valid for `m`, `ctx` and `pk`.
 */
int  hydro_sign_verify(const uint8_t *csig,
                       size_t         csig_len,
                       const void    *m,
                       size_t         mlen,
                       const char     ctx[HYDRO_CONTEXTBYTES],
                       const uint8_t  pk[HYDRO_SIGN_PUBLICKEYBYTES])
    HYDRO_CHECK_SIZE(pk, HYDRO_SIGN_PUBLICKEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Like hydro_sign_verify(), with several public keys.
 *
 * @return -1 if no key accepts the signature.
 */
int  hydro_sign_verify_keyring(const uint8_t *csig,
                               size_t         csig_len,
                               const void    *m,
                               size_t         mlen,
                               const char     ctx[HYDRO_CONTEXTBYTES],
                               const uint8_t *pks,
                               size_t         pk_count)
    HYDRO_CHECK_LIST(pks, pk_count * HYDRO_SIGN_PUBLICKEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Signing and verifying a message in parts
 * @{ */

/**
 * Starts signing or verifying a message given in parts.
 *
 * Then call hydro_sign_update() for each part, and one of the final functions, which wipe `state`, also when a signature is wrong.
 * Signatures made this way verify with hydro_sign_verify(), and the other way around.
 *
 * @return -1 only for a mistake in the call.
 */
int  hydro_sign_init(hydro_sign_state *state, const char ctx[HYDRO_CONTEXTBYTES])
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Adds a part of the message.
 *
 * @return -1 only for a mistake in the call, like a `state` that isn't set up.
 */
int  hydro_sign_update(hydro_sign_state *state, const void *m, size_t mlen)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Signs the message like hydro_sign_create(), and wipes `state`.
 *
 * @return -1 if `sk` is damaged or from another suite, or if signing went wrong.
 */
int  hydro_sign_final_create(hydro_sign_state            *state,
                             uint8_t                      csig[HYDRO_SIGN_BYTES],
                             const hydro_sign_secret_key *sk)
    HYDRO_CHECK_SIZE(csig, HYDRO_SIGN_BYTES)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Checks the signature of the message like hydro_sign_verify(), and wipes `state`.
 *
 * A wrong `csig_len` is rejected without changing `state`.
 *
 * @return -1 if the signature isn't valid.
 */
int  hydro_sign_final_verify(hydro_sign_state *state,
                             const uint8_t    *csig,
                             size_t            csig_len,
                             const uint8_t     pk[HYDRO_SIGN_PUBLICKEYBYTES])
    HYDRO_CHECK_SIZE(pk, HYDRO_SIGN_PUBLICKEYBYTES)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Like hydro_sign_final_verify(), with several public keys.
 *
 * It reads the message once, then tries matching keys until one verifies, like hydro_sign_verify_keyring().
 *
 * @return -1 if no key accepts the signature.
 */
int  hydro_sign_final_verify_keyring(hydro_sign_state *state,
                                     const uint8_t    *csig,
                                     size_t            csig_len,
                                     const uint8_t    *pks,
                                     size_t            pk_count)
    HYDRO_CHECK_LIST(pks, pk_count * HYDRO_SIGN_PUBLICKEYBYTES)
    HYDRO_WARN_UNUSED_RESULT;

/** @} */

#ifndef HYDRO_NO_UOV_EXPANDED


/* ------------------------------------------------------------------------ */
/** @name Expanded signature keys
 * Faster signing and verifying with the same key, for a lot of memory.
 * Builds with -DHYDRO_NO_UOV_EXPANDED leave them out.
 * @{ */

/**
 * A public key expanded by hydro_sign_expand_pk(), to verify faster when a key checks many signatures.
 *
 * It has about 400 KiB, so don't put it on the stack. The fields are private.
 */
typedef struct hydro_sign_pk_expanded {
    uint8_t header[HYDRO_HEADERBYTES];
    uint8_t pk_digest[32];
    uint8_t p123[412160];
    uint8_t initialized;
} hydro_sign_pk_expanded;

/**
 * A secret key expanded by hydro_sign_expand_sk(), to sign faster.
 *
 * It has about 340 KiB, so don't put it on the stack, and it holds the secret key: erase it with hydro_memzero() after use.
 * The fields are private.
 */
typedef struct hydro_sign_sk_expanded {
    uint8_t header[HYDRO_HEADERBYTES];
    uint8_t sk_seed[32];
    uint8_t pk_digest[32];
    uint8_t o_p1_s[348672];
    uint8_t initialized;
} hydro_sign_sk_expanded;

/**
 * Expands a public key for hydro_sign_verify_expanded().
 *
 * @return -1 if `pk` is from another suite.
 */
int hydro_sign_expand_pk(hydro_sign_pk_expanded *exp_pk,
                         const uint8_t           pk[HYDRO_SIGN_PUBLICKEYBYTES])
    HYDRO_CHECK_SIZE(pk, HYDRO_SIGN_PUBLICKEYBYTES)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Expands a secret key for hydro_sign_create_expanded(), and checks it like hydro_sign_sk_to_keypair().
 *
 * @return -1 if the bytes are not a signing key of this suite.
 */
int hydro_sign_expand_sk(hydro_sign_sk_expanded      *exp_sk,
                         const hydro_sign_secret_key *sk)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Signs like hydro_sign_create(), but faster.
 *
 * @return -1 if the key is from another suite, or if signing went wrong.
 */
int hydro_sign_create_expanded(uint8_t                       csig[HYDRO_SIGN_BYTES],
                               const void                   *m,
                               size_t                        mlen,
                               const char                    ctx[HYDRO_CONTEXTBYTES],
                               const hydro_sign_sk_expanded *exp_sk)
    HYDRO_CHECK_SIZE(csig, HYDRO_SIGN_BYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Checks a signature like hydro_sign_verify(), but faster.
 *
 * @return -1 if the signature isn't valid.
 */
int hydro_sign_verify_expanded(const uint8_t                *csig,
                               size_t                        csig_len,
                               const void                   *m,
                               size_t                        mlen,
                               const char                    ctx[HYDRO_CONTEXTBYTES],
                               const hydro_sign_pk_expanded *exp_pk)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/** @} */
#endif /* !HYDRO_NO_UOV_EXPANDED */
#endif /* !HYDRO_NO_PQ */


/* ------------------------------------------------------------------------ */
/** @name Keys from passwords
 * Passwords are hashed with `opslimit` rounds that take time, but not much memory, so GPUs can test guesses fast.
 * Keep a `master_key` apart from the hashes, like in a configuration file or a secure element: without it, a copy of the database doesn't let anyone test passwords.
 * @{ */

#define HYDRO_PWHASH_SALTBYTES   16
#define HYDRO_PWHASH_STOREDBYTES (HYDRO_SECRETBOX_HEADERBYTES + 131) /**< A password record: 192 bytes by default */

/**
 * A good start for `opslimit` on a computer, about 0.2 seconds.
 *
 * Small devices need less: 5000 can take as long on a Cortex-M4.
 * With `hydro_pwhash_deterministic*()`, store the value with the salt: the default can change, and that would give another key.
 */
#define HYDRO_PWHASH_OPSLIMIT_DEFAULT 1000000ULL

/**
 * Makes a key from a password, for example to encrypt a file.
 *
 * The same arguments always give the same key, so use a new random salt for each password or file.
 * `master_key` may be NULL.
 *
 * @return -1 if `master_key` is from another suite.
 */
int hydro_pwhash_deterministic(uint8_t       derived_key[HYDRO_KEYBYTES],
                               const char   *passwd,
                               size_t        passwd_len,
                               const char    ctx[HYDRO_CONTEXTBYTES],
                               const uint8_t master_key[HYDRO_KEYBYTES],
                               const uint8_t salt[HYDRO_PWHASH_SALTBYTES],
                               uint64_t      opslimit)
    HYDRO_CHECK_SIZE(derived_key, HYDRO_KEYBYTES)
    HYDRO_CHECK_SIZE(master_key, HYDRO_KEYBYTES)
    HYDRO_CHECK_SIZE(salt, HYDRO_PWHASH_SALTBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Like hydro_pwhash_deterministic(), for any number of bytes.
 *
 * A shorter output is the start of a longer one.
 * `master_key` may be NULL.
 *
 * @return -1 if `master_key` is from another suite.
 */
int hydro_pwhash_deterministic_bytes(uint8_t       *out,
                                     size_t         out_len,
                                     const char    *passwd,
                                     size_t         passwd_len,
                                     const char     ctx[HYDRO_CONTEXTBYTES],
                                     const uint8_t  master_key[HYDRO_KEYBYTES],
                                     const uint8_t  salt[HYDRO_PWHASH_SALTBYTES],
                                     uint64_t       opslimit)
    HYDRO_CHECK_SIZE(master_key, HYDRO_KEYBYTES)
    HYDRO_CHECK_SIZE(salt, HYDRO_PWHASH_SALTBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Password records
 * @{ */

/**
 * Makes `stored`, the record to save for a password, that hydro_pwhash_verify() checks a password against.
 *
 * Make `master_key` with hydro_keygen(), and don't store it with the passwords.
 * `static_key_out` and `ctx` are both NULL, or both set.
 * If they are set, this also returns the key that hydro_pwhash_derive_static_key() would give for this record.
 *
 * @return -1 if `master_key` is from another suite.
 */
int hydro_pwhash_create(uint8_t       stored[HYDRO_PWHASH_STOREDBYTES],
                        uint8_t       static_key_out[HYDRO_KEYBYTES],
                        const char   *passwd,
                        size_t        passwd_len,
                        const char    ctx[HYDRO_CONTEXTBYTES],
                        const uint8_t master_key[HYDRO_KEYBYTES],
                        uint64_t      opslimit)
    HYDRO_CHECK_SIZE(stored, HYDRO_PWHASH_STOREDBYTES)
    HYDRO_CHECK_SIZE(static_key_out, HYDRO_KEYBYTES)
    HYDRO_CHECK_SIZE(master_key, HYDRO_KEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Checks a password against its record.
 *
 * `opslimit_max` is the most work that you're willing to do for a password.
 * Don't take it from the record.
 * A record isn't tied to its account, so make sure that nobody can swap the records of two accounts.
 *
 * @return -1 for a wrong password, but also for a record that can't be opened or needs more work: hydro_pwhash_inspect() tells them apart.
 */
int hydro_pwhash_verify(const uint8_t *stored,
                        size_t         stored_len,
                        const char    *passwd,
                        size_t         passwd_len,
                        const uint8_t  master_key[HYDRO_KEYBYTES],
                        uint64_t       opslimit_max)
    HYDRO_CHECK_SIZE(master_key, HYDRO_KEYBYTES)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Like hydro_pwhash_verify(), with several master keys.
 *
 * @return -1 like hydro_pwhash_verify().
 */
int hydro_pwhash_verify_keyring(const uint8_t *stored,
                                size_t         stored_len,
                                const char    *passwd,
                                size_t         passwd_len,
                                const uint8_t *master_keys,
                                size_t         master_key_count,
                                uint64_t       opslimit_max)
    HYDRO_CHECK_LIST(master_keys, master_key_count * HYDRO_KEYBYTES)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Checks the password like hydro_pwhash_verify(), and gives a key for `ctx` that only someone who knows the password can get, for example to encrypt the data of the user.
 *
 * The key stays the same after hydro_pwhash_reencrypt() and hydro_pwhash_upgrade(), but a new record from hydro_pwhash_create() gives a new one.
 *
 * @return -1 like hydro_pwhash_verify().
 */
int hydro_pwhash_derive_static_key(uint8_t        static_key[HYDRO_KEYBYTES],
                                   const uint8_t *stored,
                                   size_t         stored_len,
                                   const char    *passwd,
                                   size_t         passwd_len,
                                   const char     ctx[HYDRO_CONTEXTBYTES],
                                   const uint8_t  master_key[HYDRO_KEYBYTES],
                                   uint64_t       opslimit_max)
    HYDRO_CHECK_SIZE(static_key, HYDRO_KEYBYTES)
    HYDRO_CHECK_SIZE(master_key, HYDRO_KEYBYTES)
    HYDRO_CHECK_CTX HYDRO_WARN_UNUSED_RESULT;

/**
 * Moves a record to `new_master_key`, without the password.
 *
 * `stored` only changes on success, and `new_master_key` can be `master_key`.
 *
 * @return -1 if `master_key` can't open the record, or `new_master_key` is from another suite.
 */
int hydro_pwhash_reencrypt(uint8_t       *stored,
                           size_t         stored_len,
                           const uint8_t  master_key[HYDRO_KEYBYTES],
                           const uint8_t  new_master_key[HYDRO_KEYBYTES])
    HYDRO_CHECK_SIZE(master_key, HYDRO_KEYBYTES)
    HYDRO_CHECK_SIZE(new_master_key, HYDRO_KEYBYTES)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Raises the work of a password check to `opslimit_new`, without the password.
 *
 * `stored` only changes on success.
 * It can't raise the work of the static key: for that, make a new record at the next login.
 *
 * @return -1 if `master_key` can't open the record, or `opslimit_new` is lower than the current work.
 */
int hydro_pwhash_upgrade(uint8_t       *stored,
                         size_t         stored_len,
                         const uint8_t  master_key[HYDRO_KEYBYTES],
                         uint64_t       opslimit_new)
    HYDRO_CHECK_SIZE(master_key, HYDRO_KEYBYTES)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * What hydro_pwhash_inspect() found.
 */
typedef struct hydro_pwhash_info {
    uint64_t opslimit_base;      /**< Work factor of the static key */
    uint64_t opslimit_curr;      /**< Work factor of a password check */
    uint64_t effective_opslimit; /**< max(opslimit_curr, target_opslimit), for a new record */
    size_t   master_key_index;   /**< Entry of `master_keys` that opened `stored` */
    bool     needs_rebase;       /**< opslimit_base < effective_opslimit: make a new record at the next login */
} hydro_pwhash_info;

/**
 * Tells how `stored` was made, quickly, and without checking a password.
 *
 * Call it before a password check, and compare `opslimit_curr` with your `opslimit_max`, to tell a problem of the server from a wrong password.
 * If no master key can open the record, `*info` is filled with zeros, and `master_key_index` is SIZE_MAX.
 *
 * @return -1 if no master key can open the record.
 */
int hydro_pwhash_inspect(hydro_pwhash_info *info,
                         const uint8_t     *stored,
                         size_t             stored_len,
                         const uint8_t     *master_keys,
                         size_t             master_key_count,
                         uint64_t           target_opslimit)
    HYDRO_CHECK_LIST(master_keys, master_key_count * HYDRO_KEYBYTES)
    HYDRO_WARN_UNUSED_RESULT;

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Random numbers
 * @{ */

/**
 * Sets up the random number generator: call this once at startup, and check the result.
 *
 * Only applications that never use random numbers, not even to make a key or a nonce, don't have to.
 * Calling it again is harmless.
 *
 * @return -1 if the entropy source failed, or with -DHYDRO_NO_PLATFORM_TRNG, until hydro_random_inject_entropy() gave a first seed.
 */
int      hydro_init(void) HYDRO_WARN_UNUSED_RESULT;

/**
 * Returns a random 32-bit number.
 */
uint32_t hydro_random_u32(void);

/**
 * Returns a random number from 0 to `upper_bound` - 1, without bias.
 *
 * It returns 0 if `upper_bound` is below 2.
 */
uint32_t hydro_random_uniform(uint32_t upper_bound);

/**
 * Fills `out` with random bytes.
 */
void     hydro_random_buf(void *out, size_t out_len);

/**
 * Fills `out` with bytes that only depend on `seed`.
 *
 * The same seed always gives the same bytes, and a shorter output is the start of a longer one.
 */
void     hydro_random_buf_deterministic(void          *out,
                                        size_t         out_len,
                                        const uint8_t  seed[HYDRO_SEEDBYTES])
    HYDRO_CHECK_SIZE(seed, HYDRO_SEEDBYTES);

/**
 * Mixes extra input into the generator.
 *
 * If the entropy source may be weak, or the same at every boot, inject a random 32-byte secret provisioned for this device, then a boot counter that was incremented and durably saved, in one call, before anything draws random numbers.
 * With -DHYDRO_NO_PLATFORM_TRNG, do it before hydro_init(), with at least 32 bytes in the first call, and otherwise right after hydro_init() succeeds.
 * A device ID can't replace them: it isn't secret, and it doesn't change between boots.
 */
void     hydro_random_inject_entropy(const void *entropy, size_t entropy_len);

/**
 * Replaces the state of the generator with a new one made from it.
 *
 * Every draw already does this.
 */
void     hydro_random_ratchet(void);

/**
 * Mixes a new seed from the entropy source into the generator, and stops the program if the source fails.
 *
 * With -DHYDRO_NO_PLATFORM_TRNG, it always stops the program: use hydro_random_inject_entropy() instead.
 * Strict C99 builds can't notice a fork(), so the child process must call it, or hydro_random_inject_entropy() with 32 new bytes with -DHYDRO_NO_PLATFORM_TRNG, before it needs random numbers.
 * The same goes for other builds if the child has the same process ID as the process that seeded the generator, like in a new PID namespace.
 * After fork() in a program with threads, the child must not use the library before exec().
 */
void     hydro_random_reseed(void);

/** @} */


/* ------------------------------------------------------------------------ */
/** @name Utilities
 * @{ */

/**
 * Erases memory, in a way that the compiler can't remove.
 */
void  hydro_memzero(void *pnt, size_t len);

/**
 * Compares two buffers in constant time.
 *
 * @return true if they are the same, and false if they aren't, or if both pointers are the same, which is usually a mistake.
 */
bool  hydro_equal(const void *b1_, const void *b2_, size_t len) HYDRO_WARN_UNUSED_RESULT;

/**
 * Writes `bin` in lowercase hexadecimal, and a final 0, into `hex`.
 *
 * `hex` needs 2 * `bin_len` + 1 bytes.
 *
 * @return `hex`.
 */
char *hydro_bin2hex(char *hex, size_t hex_maxlen, const uint8_t *bin, size_t bin_len)
    HYDRO_CHECK_SIZE(hex, hex_maxlen);

/**
 * Decodes hexadecimal, in either case, into `bin`.
 *
 * `ignore` may be NULL, or a string of characters that are skipped between bytes, like ":", but hexadecimal digits are always decoded.
 * `hex_end_p` may be NULL, and then everything in `hex` must be a digit or ignored.
 * If not, decoding stops at the first other character between two bytes, and `*hex_end_p` points to it.
 *
 * @return The number of bytes, or -1 if the input isn't valid or doesn't fit in `bin`.
 */
int   hydro_hex2bin(uint8_t     *bin,
                    size_t       bin_maxlen,
                    const char  *hex,
                    size_t       hex_len,
                    const char  *ignore,
                    const char **hex_end_p)
    HYDRO_CHECK_SIZE(bin, bin_maxlen)
    HYDRO_WARN_UNUSED_RESULT;

/**
 * Pads the `unpadded_buflen` bytes of `buf` to a multiple of `blocksize`, so that the exact length of a message doesn't show once it's encrypted.
 *
 * There is always at least one byte of padding, and the result must fit in `max_buflen` bytes.
 * With a power of 2 as `blocksize`, the time it takes doesn't depend on the length.
 *
 * @return The new length, or -1 if it doesn't fit in `max_buflen`.
 */
int   hydro_pad(unsigned char *buf,
                size_t         unpadded_buflen,
                size_t         blocksize,
                size_t         max_buflen) HYDRO_WARN_UNUSED_RESULT;

/**
 * Finds the length of a message padded by hydro_pad().
 *
 * `buf` doesn't change.
 *
 * @return The length without the padding, or -1 if the padding isn't valid.
 */
int   hydro_unpad(const unsigned char *buf,
                  size_t               padded_buflen,
                  size_t               blocksize) HYDRO_WARN_UNUSED_RESULT;

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* HYDROGEN_H */

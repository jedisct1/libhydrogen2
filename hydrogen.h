#ifndef HYDROGEN_H
#define HYDROGEN_H


/* ------------------------------------------------------------------------ */

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h> /* Exact-width uint8_t, uint16_t, uint32_t, uint64_t */

#if CHAR_BIT != 8
#error "libhydrogen v2 requires 8-bit bytes (CHAR_BIT == 8)"
#endif

/* Strict C99 builds use nothing but these four headers and portable code.
 * That's the case with -DHYDRO_STRICT_C99, and in freestanding builds without -DHYDRO_PLATFORM_EXTENSIONS. */
#if defined(HYDRO_STRICT_C99) || \
    ((!defined(__STDC_HOSTED__) || (__STDC_HOSTED__ == 0)) && \
     !defined(HYDRO_PLATFORM_EXTENSIONS))
#define HYDRO_INTERNAL_STRICT_C99 1
#else
#define HYDRO_INTERNAL_STRICT_C99 0
#endif

#if !HYDRO_INTERNAL_STRICT_C99 && (defined(__clang__) || defined(__GNUC__))
#define HYDRO_WARN_UNUSED_RESULT __attribute__((warn_unused_result))
#else
#define HYDRO_WARN_UNUSED_RESULT
#endif

#ifdef __cplusplus
extern "C" {
#endif


/* ------------------------------------------------------------------------ */

void  hydro_memzero(void *pnt, size_t len);

bool  hydro_equal(const void *b1_, const void *b2_, size_t len) HYDRO_WARN_UNUSED_RESULT;

char *hydro_bin2hex(char *hex, size_t hex_maxlen, const uint8_t *bin, size_t bin_len);

int   hydro_hex2bin(uint8_t     *bin,
                    size_t       bin_maxlen,
                    const char  *hex,
                    size_t       hex_len,
                    const char  *ignore,
                    const char **hex_end_p)
    HYDRO_WARN_UNUSED_RESULT;

int   hydro_pad(unsigned char *buf,
                size_t         unpadded_buflen,
                size_t         blocksize,
                size_t         max_buflen) HYDRO_WARN_UNUSED_RESULT;

int   hydro_unpad(const unsigned char *buf,
                  size_t               padded_buflen,
                  size_t               blocksize) HYDRO_WARN_UNUSED_RESULT;

#ifdef __cplusplus
}
#endif

#endif /* HYDROGEN_H */

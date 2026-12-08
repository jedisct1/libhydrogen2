/*
 * ChibiOS 21.11.5
 * https://github.com/ChibiOS/ChibiOS/blob/ver21.11.5/os/hal/include/hal_trng.h
 *
 * With CHIBIOS_20_3, trngStart() is the one of ChibiOS 20.3.4
 * https://github.com/ChibiOS/ChibiOS/blob/ver20.3.4/os/hal/include/hal_trng.h
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef HAL_USE_TRNG
#    define HAL_USE_TRNG 1
#endif

typedef int32_t msg_t;

typedef enum { TRNG_READY = 2 } trngstate_t;

typedef struct hal_trng_config TRNGConfig;

typedef struct hal_trng_driver {
    trngstate_t state;
} TRNGDriver;

extern TRNGDriver TRNGD1;

#ifdef CHIBIOS_20_3
void trngStart(TRNGDriver *trngp, const TRNGConfig *config);
#else
msg_t trngStart(TRNGDriver *trngp, const TRNGConfig *config);
#endif
bool trngGenerate(TRNGDriver *trngp, size_t size, uint8_t *out);

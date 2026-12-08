/* What the headers of the F4 and of the L4 have in common. */
#pragma once

#include <stdint.h>

typedef struct {
    volatile uint32_t AHB1ENR;
    volatile uint32_t AHB2ENR;
} RCC_TypeDef;

typedef struct {
    volatile uint32_t CR;
    volatile uint32_t SR;
    volatile uint32_t DR;
} RNG_TypeDef;

#define RNG_CR_RNGEN (0x1UL << 2U)
#define RNG_SR_DRDY  (0x1UL << 0U)
#define RNG_SR_CECS  (0x1UL << 1U)
#define RNG_SR_SECS  (0x1UL << 2U)
#define RNG_SR_SEIS  (0x1UL << 6U)

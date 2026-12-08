/*
 * CMSIS device L4 1.7.5
 * https://github.com/STMicroelectronics/cmsis-device-l4/blob/v1.7.5/Include/stm32l476xx.h
 */
#pragma once

#include "stm32.h"

#define RCC               ((RCC_TypeDef *) 0x40021000UL)
#define RCC_AHB2ENR_RNGEN (0x1UL << 18U)
#define RNG               ((RNG_TypeDef *) 0x50060800UL)

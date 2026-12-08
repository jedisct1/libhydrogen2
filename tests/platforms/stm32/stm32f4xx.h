/*
 * CMSIS device F4 2.6.12
 * https://github.com/STMicroelectronics/cmsis-device-f4/blob/v2.6.12/Include/stm32f407xx.h
 * https://github.com/STMicroelectronics/cmsis-device-f4/blob/v2.6.12/Include/stm32f410rx.h
 */
#pragma once

#include "stm32.h"

#if defined(STM32F407xx)
#    define RCC               ((RCC_TypeDef *) 0x40023800UL)
#    define RCC_AHB2ENR_RNGEN (0x1UL << 6U)
#    define RNG               ((RNG_TypeDef *) 0x50060800UL)
#elif defined(STM32F410Rx)
#    define RCC               ((RCC_TypeDef *) 0x40023800UL)
#    define RCC_AHB1ENR_RNGEN (0x1UL << 31U)
#    define RNG               ((RNG_TypeDef *) 0x40080000UL)
#endif

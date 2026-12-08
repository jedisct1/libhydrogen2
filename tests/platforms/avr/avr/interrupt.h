/*
 * avr-libc 2.3.2
 * https://github.com/avrdudes/avr-libc/blob/avr-libc-2_3_2-release/include/avr/interrupt.h
 */
#pragma once

#define sei() __asm__ __volatile__("sei" ::: "memory")
#define cli() __asm__ __volatile__("cli" ::: "memory")

#ifdef __AVR_ARCH__
#    define __INTR_ATTRS __signal__, __used__
#else
#    define __INTR_ATTRS __used__
#endif

#define ISR(vector, ...)                                               \
    void vector(void) __attribute__((__INTR_ATTRS)) __VA_ARGS__;       \
    void vector(void)

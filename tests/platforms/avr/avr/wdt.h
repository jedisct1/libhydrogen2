/*
 * avr-libc 2.3.2
 * https://github.com/avrdudes/avr-libc/blob/avr-libc-2_3_2-release/include/avr/wdt.h
 */
#pragma once

#define wdt_reset() __asm__ __volatile__("wdr")

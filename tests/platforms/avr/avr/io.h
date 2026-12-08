/*
 * avr-libc 2.3.2
 * https://github.com/avrdudes/avr-libc/blob/avr-libc-2_3_2-release/include/avr/sfr_defs.h
 * https://github.com/avrdudes/avr-libc/blob/avr-libc-2_3_2-release/include/avr/iom328p.h
 * https://github.com/avrdudes/avr-libc/blob/avr-libc-2_3_2-release/include/avr/iotnx5.h
 */
#pragma once

#include <stdint.h>

#define _BV(bit)              (1 << (bit))
#define _SFR_MEM8(mem_addr)   (*(volatile uint8_t *) (uintptr_t) (mem_addr))
#define _SFR_MEM16(mem_addr)  (*(volatile uint16_t *) (uintptr_t) (mem_addr))
#define _SFR_IO8(io_addr)     _SFR_MEM8((io_addr) + 0x20)
#define _SFR_MEM_ADDR(sfr)    ((uint16_t) (uintptr_t) &(sfr))
#define _VECTOR(N)            __vector_##N

#define SREG  _SFR_IO8(0x3F)
#define MCUSR _SFR_IO8(0x34)
#define WDRF  3
#define WDE   3
#define WDCE  4
#define WDIE  6

#if defined(__AVR_ATmega328P__)
#    define WDTCSR   _SFR_MEM8(0x60)
#    define TIFR1    _SFR_IO8(0x16)
#    define TIMSK1   _SFR_MEM8(0x6F)
#    define TCCR1A   _SFR_MEM8(0x80)
#    define TCCR1B   _SFR_MEM8(0x81)
#    define CS10     0
#    define TCNT1    _SFR_MEM16(0x84)
#    define TCNT1H   _SFR_MEM8(0x85)
#    define WDT_vect _VECTOR(6)
#elif defined(__AVR_ATtiny85__)
#    define TCNT1    _SFR_IO8(0x2F)
#    define WDT_vect _VECTOR(12)
#endif

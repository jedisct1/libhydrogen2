#include <avr/interrupt.h>
#include <avr/io.h>
#include <avr/wdt.h>

#if !defined(WDTCSR) || !defined(WDT_vect) || !defined(TCNT1H) || !defined(TIMSK1)
#    error "This AVR can't time its watchdog: build with -DHYDRO_CUSTOM_RANDOM"
#endif

/*
 * There is no generator, so this measures the jitter between the watchdog and the main clock.
 *
 * The watchdog fires every 16 ms, and that only gives one bit, so this takes between 4 and 8 seconds.
 * Interrupts are enabled during that time, even with a custom lock. Disable the ones that use the library before.
 * Timer 1 has to be configured again after that.
 * WDRF is cleared, so read it before hydro_init() to know if the watchdog did a reset.
 */
#define HYDRO_INTERNAL_AVR_SAMPLES 256

__unsafe static volatile uint16_t hydro_internal_avr_period;
__unsafe static volatile bool     hydro_internal_avr_fired;

ISR(WDT_vect)
{
    __unsafe static uint16_t previous;
    uint16_t                 now;

    __unsafe
    {
        now = TCNT1;
    }
    hydro_internal_avr_period = (uint16_t) (now - previous);
    hydro_internal_avr_fired  = true;
    previous                  = now;
}

/* The second write has to be done within 4 cycles, so it can't be in C. */
__unsafe static void
hydro_internal_avr_set_watchdog(uint8_t wdtcsr)
{
    wdt_reset();
    __asm__ __volatile__("sts %0, %1\n\t"
                         "sts %0, %2"
                         :
                         : "n"(_SFR_MEM_ADDR(WDTCSR)), "r"((uint8_t) (_BV(WDCE) | _BV(WDE))),
                         "r"(wdtcsr));
}

static bool
hydro_internal_avr_wait(uint16_t *period)
{
    uint32_t timeout = 0x100000UL;

    hydro_internal_avr_fired = false;
    while (!hydro_internal_avr_fired) {
        if (timeout-- == 0U) {
            return false;
        }
    }
    /* Reading 16 bits takes two instructions. */
    __unsafe
    {
        cli();
        *period = hydro_internal_avr_period;
        sei();
    }

    return true;
}

/* Returns how many samples had some jitter. */
static uint16_t
hydro_internal_avr_collect(uint8_t seed[32])
{
    uint64_t st[25];
    uint8_t  samples[64] = { 0 };
    uint8_t  pos         = 0;
    uint16_t count       = 0;
    uint16_t previous    = 0;
    uint16_t period;
    uint16_t tries;

    /* The first period is not a full one. */
    if (!hydro_internal_avr_wait(&period)) {
        return 0;
    }
    hydro_internal_duplex_init(st, samples, 0);
    for (tries = 0; count < HYDRO_INTERNAL_AVR_SAMPLES && tries < 2 * HYDRO_INTERNAL_AVR_SAMPLES;
         tries++) {
        if (!hydro_internal_avr_wait(&period)) {
            break;
        }
        if (period != previous) {
            count++;
        }
        previous = period;

        samples[pos]     = (uint8_t) period;
        samples[pos + 1] = (uint8_t) (period >> 8);
        pos              = (uint8_t) (pos + 2);
        if (pos == sizeof samples) {
            hydro_internal_absorb_chunk(st, samples, pos, HYDRO_INTERNAL_TRAILER_AD_ONLY);
            pos = 0;
        }
    }
    hydro_internal_absorb_chunk(st, samples, pos, HYDRO_INTERNAL_TRAILER_AD_ONLY);
    hydro_internal_deck_squeeze_final(st, seed, 32);
    hydro_internal_wipe(samples, sizeof samples);

    return count;
}

__unsafe static int
hydro_internal_entropy(uint8_t seed[32])
{
    const uint8_t sreg   = SREG;
    const uint8_t wdtcsr = WDTCSR;
    const uint8_t tccr1a = TCCR1A;
    const uint8_t tccr1b = TCCR1B;
    const uint8_t timsk1 = TIMSK1;
    uint16_t      count  = 0;

    cli();
    TIMSK1 = 0;
    TCCR1A = 0;
    TCCR1B = _BV(CS10);
    MCUSR &= (uint8_t) ~_BV(WDRF);
    hydro_internal_avr_set_watchdog(_BV(WDIE));
    /* With the WDTON fuse, the watchdog can only do a reset. */
    if ((WDTCSR & _BV(WDE)) == 0) {
        sei();
        count = hydro_internal_avr_collect(seed);
        cli();
    }
    hydro_internal_avr_set_watchdog(wdtcsr);
    TCCR1B = tccr1b;
    TCCR1A = tccr1a;
    /* Writing ones clears the pending interrupts. */
    TIFR1  = 0xff;
    TIMSK1 = timsk1;
    SREG   = sreg;

    return count < HYDRO_INTERNAL_AVR_SAMPLES ? -1 : 0;
}

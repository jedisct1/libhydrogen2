#if defined(STM32F4)
#    include <stm32f4xx.h>
#else
#    include <stm32l4xx.h>
#endif

#ifndef RNG
#    error "This STM32 has no random number generator: build with -DHYDRO_CUSTOM_RANDOM"
#endif

__unsafe static int
hydro_internal_stm32_read(uint32_t *word)
{
    uint32_t timeout = 0x100000U;
    uint32_t sr;

    do {
        sr = RNG->SR;
        if ((sr & (RNG_SR_SEIS | RNG_SR_SECS | RNG_SR_CECS)) != 0U || timeout-- == 0U) {
            return -1;
        }
    } while ((sr & RNG_SR_DRDY) == 0U);
    *word = RNG->DR;

    return 0;
}

/* The application has to configure the clock of the generator. */
__unsafe static int
hydro_internal_entropy(uint8_t seed[32])
{
    uint32_t previous;
    uint32_t word;
    int      i;

    /* The clock needs two cycles to start, and reading the register is enough to wait. */
#ifdef RCC_AHB2ENR_RNGEN
    RCC->AHB2ENR |= RCC_AHB2ENR_RNGEN;
    (void) RCC->AHB2ENR;
#else
    RCC->AHB1ENR |= RCC_AHB1ENR_RNGEN;
    (void) RCC->AHB1ENR;
#endif
    /* Clear old errors. */
    RNG->SR = 0U;
    RNG->CR &= ~RNG_CR_RNGEN;
    RNG->CR |= RNG_CR_RNGEN;

    /* RM0090 says to ignore the first word, and to compare every other one with the previous one. */
    if (hydro_internal_stm32_read(&previous) != 0) {
        return -1;
    }
    for (i = 0; i < 32; i += 4) {
        if (hydro_internal_stm32_read(&word) != 0 || word == previous) {
            return -1;
        }
        hydro_internal_store32_le(&seed[i], word);
        previous = word;
    }
    return 0;
}

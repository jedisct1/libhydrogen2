#include <bootloader_random.h>
#include <esp_random.h>
#include <esp_rom_sys.h>

/*
 * The generator needs a noise source, so this enables the ADC.
 * Call hydro_init() before using the radio or the ADC, and don't call hydro_random_reseed() after.
 */
__unsafe static int
hydro_internal_entropy(uint8_t seed[32])
{
    int i;

    bootloader_random_enable();
    for (i = 0; i < 32; i += 4) {
        /* esp_fill_random() waits long enough for the radio, but not for the ADC. */
        esp_rom_delay_us(64);
        esp_fill_random(&seed[i], 4);
    }
    bootloader_random_disable();

    return 0;
}

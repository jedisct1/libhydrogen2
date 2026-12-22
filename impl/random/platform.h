/*
 * Where the entropy comes from, and how to lock the DRBG.
 *
 * HYDRO_INTERNAL_RNG_HAS_SOURCE is 0 if the application has to provide the entropy.
 * HYDRO_INTERNAL_POSIX is 1 if there are POSIX threads and processes.
 *
 * Applications may have to define CHIBIOS, STM32F4 or STM32L4: ChibiOS and STM32CubeMX don't do it.
 */

#if HYDRO_INTERNAL_STRICT_C99
/* These have to be first, because they can also run on top of another system. */
#elif defined(__ZEPHYR__)
#    define HYDRO_INTERNAL_RNG_BACKEND "zephyr.h"
#    define HYDRO_INTERNAL_RNG_MUTEX   "mutex_zephyr.h"
#elif defined(RIOT_VERSION)
#    define HYDRO_INTERNAL_RNG_BACKEND "riot.h"
#    define HYDRO_INTERNAL_RNG_MUTEX   "mutex_riot.h"
#elif defined(CHIBIOS)
#    define HYDRO_INTERNAL_RNG_BACKEND "chibios.h"
#    define HYDRO_INTERNAL_RNG_MUTEX   "mutex_chibios.h"
#elif defined(_WIN32)
#    define HYDRO_INTERNAL_RNG_BACKEND "windows.h"
#    define HYDRO_INTERNAL_RNG_MUTEX   "mutex_windows.h"
#elif defined(__unix__) || defined(__unix) || defined(__linux__) || defined(__APPLE__) || \
    defined(__HAIKU__)
#    define HYDRO_INTERNAL_POSIX       1
#    define HYDRO_INTERNAL_RNG_BACKEND "unix.h"
#    define HYDRO_INTERNAL_RNG_MUTEX   "mutex_posix.h"
#elif defined(__wasm__)
#    define HYDRO_INTERNAL_RNG_BACKEND "wasm.h"
#    ifdef _REENTRANT
#        define HYDRO_INTERNAL_RNG_MUTEX "mutex_posix.h"
#    endif
#elif defined(__CHERIOT__)
#    define HYDRO_INTERNAL_RNG_BACKEND "cheriot.h"
#    define HYDRO_INTERNAL_RNG_MUTEX   "mutex_cheriot.h"
#elif defined(ESP32) || defined(ESP_PLATFORM)
#    define HYDRO_INTERNAL_RNG_BACKEND "esp32.h"
#    define HYDRO_INTERNAL_RNG_MUTEX   "mutex_esp32.h"
#elif defined(NRF52805_XXAA) || defined(NRF52810_XXAA) || defined(NRF52811_XXAA) || \
    defined(NRF52820_XXAA) || defined(NRF52832_XXAA) || defined(NRF52832_XXAB) ||   \
    defined(NRF52833_XXAA) || defined(NRF52840_XXAA)
#    define HYDRO_INTERNAL_RNG_BACKEND "nrf52.h"
#elif defined(PICO_BUILD)
#    define HYDRO_INTERNAL_RNG_BACKEND "rp2040.h"
#    define HYDRO_INTERNAL_RNG_MUTEX   "mutex_rp2040.h"
#elif defined(STM32F4) || defined(STM32L4)
#    define HYDRO_INTERNAL_RNG_BACKEND "stm32.h"
#elif defined(__AVR__)
#    define HYDRO_INTERNAL_RNG_BACKEND "avr.h"
#endif

#ifndef HYDRO_INTERNAL_POSIX
#    define HYDRO_INTERNAL_POSIX 0
#endif
#if HYDRO_INTERNAL_POSIX
#    include <sys/types.h>
#    include <unistd.h>
#endif

#if defined(HYDRO_NO_PLATFORM_TRNG)
#    define HYDRO_INTERNAL_RNG_HAS_SOURCE  0
#elif defined(HYDRO_CUSTOM_RANDOM)
#    define HYDRO_INTERNAL_RNG_HAS_SOURCE  1
#    include "custom.h"
#elif defined(HYDRO_INTERNAL_RNG_BACKEND)
#    define HYDRO_INTERNAL_RNG_HAS_SOURCE 1
#    include HYDRO_INTERNAL_RNG_BACKEND
#else
#    error "Unknown platform: build with -DHYDRO_CUSTOM_RANDOM or -DHYDRO_NO_PLATFORM_TRNG"
#endif

#ifndef HYDRO_INTERNAL_RNG_AUTO_RESEED
#    define HYDRO_INTERNAL_RNG_AUTO_RESEED 0
#endif

#ifdef HYDRO_CUSTOM_RANDOM_LOCK
#    undef HYDRO_INTERNAL_RNG_MUTEX
#    define HYDRO_INTERNAL_RNG_MUTEX "mutex_custom.h"
#endif

#if defined(HYDRO_RANDOM_LOCK)
#    define HYDRO_INTERNAL_RNG_LOCK()   HYDRO_RANDOM_LOCK()
#    define HYDRO_INTERNAL_RNG_UNLOCK() HYDRO_RANDOM_UNLOCK()
#elif defined(HYDRO_INTERNAL_RNG_MUTEX)
#    include HYDRO_INTERNAL_RNG_MUTEX
#    define HYDRO_INTERNAL_RNG_LOCK()   hydro_internal_rng_lock()
#    define HYDRO_INTERNAL_RNG_UNLOCK() hydro_internal_rng_unlock()
#else
/* If there are several tasks, the application has to provide a lock. */
#    define HYDRO_INTERNAL_RNG_LOCK()   (void) 0
#    define HYDRO_INTERNAL_RNG_UNLOCK() (void) 0
#endif

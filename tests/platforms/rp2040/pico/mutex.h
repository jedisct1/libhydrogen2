/*
 * Pico SDK 2.3.1
 * https://github.com/raspberrypi/pico-sdk/blob/2.3.1/src/common/pico_sync/include/pico/mutex.h
 */
#pragma once

#include <stdint.h>

typedef struct {
    volatile uint32_t *spin_lock;
    int8_t             owner;
} mutex_t;

#define auto_init_mutex(name) static __attribute__((section(".mutex_array"))) mutex_t name

void mutex_enter_blocking(mutex_t *mtx);
void mutex_exit(mutex_t *mtx);

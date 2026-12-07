/*
 * ESP-IDF 6.1.1
 * https://github.com/espressif/esp-idf/tree/v6.1.1/components/freertos
 */
#pragma once

#include <stdint.h>

typedef int      BaseType_t;
typedef uint32_t TickType_t;

typedef struct {
    uint32_t owner;
    uint32_t count;
} portMUX_TYPE;

typedef struct xSTATIC_QUEUE {
    void *pvDummy1[3];
} StaticSemaphore_t;

#define pdTRUE                       ((BaseType_t) 1)
#define portMAX_DELAY                ((TickType_t) 0xffffffffUL)
#define portMUX_INITIALIZER_UNLOCKED { .owner = 0xB33FFFFF, .count = 0 }

void vPortEnterCritical(portMUX_TYPE *mux);
void vPortExitCritical(portMUX_TYPE *mux);

/*
 * ESP-IDF 6.1.1
 * https://github.com/espressif/esp-idf/tree/v6.1.1/components/freertos
 */
#pragma once

#include <freertos/FreeRTOS.h>

typedef struct QueueDefinition *SemaphoreHandle_t;

/* These are macros in FreeRTOS. */
SemaphoreHandle_t xSemaphoreCreateMutexStatic(StaticSemaphore_t *pxMutexBuffer);
BaseType_t        xSemaphoreTake(SemaphoreHandle_t xSemaphore, TickType_t xBlockTime);
BaseType_t        xSemaphoreGive(SemaphoreHandle_t xSemaphore);

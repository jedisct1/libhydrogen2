/*
 * ESP-IDF 6.1.1
 * https://github.com/espressif/esp-idf/tree/v6.1.1/components/freertos
 */
#pragma once

#include <freertos/FreeRTOS.h>

#define taskENTER_CRITICAL(x) vPortEnterCritical(x)
#define taskEXIT_CRITICAL(x)  vPortExitCritical(x)

/*
 * ESP-IDF 6.1.1
 * https://github.com/espressif/esp-idf/blob/v6.1.1/components/esp_hw_support/include/esp_random.h
 */
#pragma once

#include <stddef.h>

void esp_fill_random(void *buf, size_t len);

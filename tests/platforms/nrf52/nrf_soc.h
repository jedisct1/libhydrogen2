/*
 * nRF5 SDK 17.1.0, SoftDevice S112 7.3.0
 * https://github.com/tsl0922/EPD-nRF5/blob/master/SDK/17.1.0_ddde560/components/softdevice/s112/headers/nrf_soc.h
 * https://github.com/tsl0922/EPD-nRF5/blob/master/SDK/17.1.0_ddde560/components/softdevice/s112/headers/nrf_error_soc.h
 *
 * Nordic only distributes the SDK as an archive, so this is a copy of it.
 */
#pragma once

#include <stdint.h>

#define NRF_SUCCESS                          (0x0 + 0)
#define NRF_ERROR_SOC_RAND_NOT_ENOUGH_VALUES (0x2000 + 7)

uint32_t sd_rand_application_vector_get(uint8_t *p_buff, uint8_t length);

/*
 * CHERIoT RTOS, commit f8e2e28f0f63
 * https://github.com/CHERIoT-Platform/cheriot-rtos/blob/f8e2e28f0f634b7aed1f448738b89791767e190a/sdk/include/randombytes.h
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

int randombytes(uint8_t *output, size_t n);

/*
 * Zephyr 4.5.1
 * https://github.com/zephyrproject-rtos/zephyr/blob/v4.5.1/include/zephyr/random/random.h
 */
#pragma once

#include <stddef.h>

int sys_csrand_get(void *dst, size_t len);

/*
 * Threads and time in Zephyr 4.5.1
 * https://github.com/zephyrproject-rtos/zephyr/tree/v4.5.1/include/zephyr
 */
#pragma once

#include <stdint.h>

typedef int64_t k_ticks_t;

typedef struct {
    k_ticks_t ticks;
} k_timeout_t;

struct k_thread;

struct k_mutex {
    struct k_thread *owner;
    uint32_t         lock_count;
};

#define K_FOREVER ((k_timeout_t) { -1 })

#define K_MUTEX_DEFINE(name) \
    struct k_mutex name __attribute__((section("._k_mutex.static." #name), used)) = { 0, 0 }

int k_mutex_lock(struct k_mutex *mutex, k_timeout_t timeout);
int k_mutex_unlock(struct k_mutex *mutex);

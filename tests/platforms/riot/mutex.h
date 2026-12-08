/*
 * RIOT 2026.10
 * https://github.com/RIOT-OS/RIOT/blob/2026.10/core/include/mutex.h
 */
#pragma once

#include <stddef.h>

typedef struct list_node {
    struct list_node *next;
} list_node_t;

typedef struct {
    list_node_t queue;
} mutex_t;

#define MUTEX_INIT { .queue = { .next = NULL } }

void mutex_lock(mutex_t *mutex);
void mutex_unlock(mutex_t *mutex);

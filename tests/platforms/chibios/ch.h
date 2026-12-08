/*
 * ChibiOS 21.11.5
 * https://github.com/ChibiOS/ChibiOS/blob/ver21.11.5/os/rt/include/chmtx.h
 */
#pragma once

#include <stddef.h>

typedef struct ch_queue {
    struct ch_queue *next;
    struct ch_queue *prev;
} ch_queue_t;

typedef struct ch_mutex {
    ch_queue_t        queue;
    struct ch_thread *owner;
    struct ch_mutex  *next;
} mutex_t;

#define __CH_QUEUE_DATA(name) { &(name), &(name) }
#define __MUTEX_DATA(name)    { __CH_QUEUE_DATA(name.queue), NULL, NULL }
#define MUTEX_DECL(name)      mutex_t name = __MUTEX_DATA(name)

void chMtxLock(mutex_t *mp);
void chMtxUnlock(mutex_t *mp);

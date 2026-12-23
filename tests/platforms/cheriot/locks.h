/*
 * CHERIoT RTOS, commit f8e2e28f0f63
 * https://github.com/CHERIoT-Platform/cheriot-rtos/blob/f8e2e28f0f634b7aed1f448738b89791767e190a/sdk/include/locks.h
 */
#pragma once

#include <stdint.h>

struct FlagLockState {
    _Atomic(uint32_t) lockWord;
};

void flaglock_priority_inheriting_lock(struct FlagLockState *lock);
void flaglock_unlock(struct FlagLockState *lock);

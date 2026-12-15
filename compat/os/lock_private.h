#pragma once
#include <os/lock.h>
#define OS_UNFAIR_LOCK_DATA_SYNCHRONIZATION 0x10000
void os_unfair_lock_lock_with_options(os_unfair_lock_t lock, uint32_t options);

#pragma once
#include <os/lock.h>
#define OS_UNFAIR_LOCK_DATA_SYNCHRONIZATION 0x10000
void os_unfair_lock_lock_with_options(os_unfair_lock_t lock, uint32_t options);
static inline void os_unfair_lock_scoped_guard_unlock(os_unfair_lock_t *guard) { os_unfair_lock_unlock(*guard); }
#define os_unfair_lock_lock_scoped_guard(guard_name, lock) os_unfair_lock_t guard_name __attribute__((cleanup(os_unfair_lock_scoped_guard_unlock))) = (os_unfair_lock_lock(lock), (lock))

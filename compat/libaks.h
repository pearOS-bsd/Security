/* The AppleKeyStore types trustd's and secd's headers name (there is no key store on pearOS).  SPDX-License-Identifier: BSD-2-Clause */
#pragma once
#include <stdint.h>
#include <stddef.h>
typedef int32_t keybag_handle_t;
typedef int32_t keyclass_t;
typedef uint32_t keybag_state_t;
#define bad_keybag_handle ((keybag_handle_t)-1)
#define session_keybag_handle ((keybag_handle_t)0)
#define device_keybag_handle ((keybag_handle_t)0)
#define keybag_state_unlocked 0
#define keybag_state_locked 1
#define keybag_state_no_pin 2
#define keybag_state_been_unlocked 4
typedef void *aks_ref_key_t;
int aks_get_lock_state(keybag_handle_t handle, keybag_state_t *state);

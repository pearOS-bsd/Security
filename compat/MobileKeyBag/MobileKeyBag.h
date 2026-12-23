/* SPDX-License-Identifier: BSD-2-Clause
 * The MobileKeyBag calls of SecItemServer.c's mkb_open_keybag (restore of a backup keybag): declared, not provided on pearOS. */
#pragma once
#include <CoreFoundation/CoreFoundation.h>
typedef void *MKBKeyBagHandleRef;
enum { kMobileKeyBagSuccess = 0 };
int MKBKeyBagCreateWithData(CFDataRef data, MKBKeyBagHandleRef *handle);
int MKBKeyBagUnlock(MKBKeyBagHandleRef handle, CFDataRef passcode);
int MKBKeyBagGetAKSHandle(MKBKeyBagHandleRef handle, int32_t *aks_handle);

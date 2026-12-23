/* SPDX-License-Identifier: BSD-2-Clause
 * ctkloginhelper.h (CryptoTokenKit): the smart card enforcement setting of a user.  pearOS has no CryptoTokenKit smart card login: nothing is enforced (see docs development/AUTHD.md). */
#pragma once
#include <CoreFoundation/CoreFoundation.h>
typedef enum { kTKEnforceSmartcard = 1 } TKSmartcardSetting;
static inline int TKGetSmartcardSettingForUser(TKSmartcardSetting setting, const void *user) { (void)setting; (void)user; return 0; }

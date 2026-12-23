/* SPDX-License-Identifier: BSD-2-Clause
 * SCDynamicStoreCopySpecificPrivate.h (SystemConfiguration, private): the console sessions; authd (agent.c) soft links the call. */
#pragma once
#include <CoreFoundation/CoreFoundation.h>
typedef const struct __SCDynamicStore *SCDynamicStoreRef;
CFArrayRef SCDynamicStoreCopyConsoleInformation(SCDynamicStoreRef store);

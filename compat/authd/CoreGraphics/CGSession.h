/* SPDX-License-Identifier: BSD-2-Clause
 * CGSession.h of CoreGraphics: the keys of the session dictionaries.  authd's own binary (26.7.2) has no import of them (no link to CoreGraphics): the keys are local strings,
 * as the console information of SystemConfiguration (SCDynamicStoreCopyConsoleInformation) carries them. */
#pragma once
#include <CoreFoundation/CoreFoundation.h>
static const CFStringRef kCGSessionUserIDKey = CFSTR("kCGSSessionUserIDKey");
static const CFStringRef kCGSessionOnConsoleKey = CFSTR("kCGSSessionOnConsoleKey");

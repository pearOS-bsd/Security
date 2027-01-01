// SPDX-License-Identifier: BSD-2-Clause
// CoreAnalytics.framework.  The Mac's library sends events over XPC to com.apple.analyticsd, which decides what is collected.  pearOS collects no
// telemetry and has no analyticsd: no event is in use, so nothing is built or sent.
#include <CoreFoundation/CoreFoundation.h>
#include <stdbool.h>
#define EXPORT __attribute__((visibility("default")))
EXPORT bool AnalyticsSendEvent(CFStringRef name, CFDictionaryRef payload) { (void)name; (void)payload; return false; }
EXPORT bool AnalyticsSendEventLazy(CFStringRef name, CFDictionaryRef (^payload)(void)) { (void)name; (void)payload; return false; }

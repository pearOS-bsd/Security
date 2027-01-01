// SPDX-License-Identifier: BSD-2-Clause
// libDiagnosticMessagesClient.dylib.  On macOS 26.7.2 msgtracer_log_with_keys turns its keys into an analytics event named by the domain
// (AnalyticsSendEventLazy), built only when the event is collected.
#include <CoreFoundation/CoreFoundation.h>
#include <stdbool.h>
extern bool AnalyticsSendEventLazy(CFStringRef name, CFDictionaryRef (^payload)(void));
__attribute__((visibility("default"))) int msgtracer_log_with_keys(const char *domain, int level, ...) {
	(void)level;
	CFStringRef name = domain ? CFStringCreateWithCString(NULL, domain, kCFStringEncodingUTF8) : NULL;
	if (!name) return 0;
	AnalyticsSendEventLazy(name, ^{ return (CFDictionaryRef)NULL; });
	CFRelease(name);
	return 0;
}

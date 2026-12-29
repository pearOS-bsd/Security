/* CoreEntitlements' Foundation helpers (libCoreEntitlements.dylib), the one SecTask.c calls, next to Apple's own wrappers in utilities/entitlements.h. */
#pragma once
#include <CoreFoundation/CoreFoundation.h>
#include <CoreEntitlements/CoreEntitlements.h>
__BEGIN_DECLS
CEError_t CEQueryContextToCFDictionary(CEQueryContext_t ctx, CFMutableDictionaryRef *dictionary);
extern const CERuntime_t CECRuntime;	/* libCoreEntitlements */
CEError_t CESerializeCFDictionary(CERuntime_t rt, CFDictionaryRef dictionary, CFDataRef *der);
__END_DECLS
#include <utilities/entitlements.h>

/* CoreEntitlements' Foundation helpers (libCoreEntitlements.dylib), the one SecTask.c calls, next to Apple's own wrappers in utilities/entitlements.h. */
#pragma once
#include <CoreFoundation/CoreFoundation.h>
#include <CoreEntitlements/CoreEntitlements.h>
__BEGIN_DECLS
CEError_t CEQueryContextToCFDictionary(CEQueryContext_t ctx, CFMutableDictionaryRef *dictionary);
__END_DECLS
#include <utilities/entitlements.h>

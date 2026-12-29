/* CoreFoundation private bundle creation.  _CFBundleCreateUniqueWithOptions(alloc, url, unused, options):
 * kCFBundleCreateWithExecutableURLIfMightBeBundle is 4 (disassembly of _CFBundleCreateWithExecutableURLIfMightBeBundle, macOS 26.7.2).
 * The bit of kCFBundleCreateSkippingCryptexNormalization is not known and not set.  BSD-2-Clause. */
#pragma once
#include <CoreFoundation/CoreFoundation.h>
typedef CFOptionFlags CFBundleCreateOptions;
#define kCFBundleCreateSkippingCryptexNormalization 0
#define kCFBundleCreateWithExecutableURLIfMightBeBundle 4
#ifdef __cplusplus
extern "C" {
#endif
CFBundleRef _CFBundleCreateUnique(CFAllocatorRef allocator, CFURLRef url);
CFBundleRef _CFBundleCreateUniqueWithOptions(CFAllocatorRef allocator, CFURLRef url, void *unused, CFBundleCreateOptions options);
#ifdef __cplusplus
}
#endif

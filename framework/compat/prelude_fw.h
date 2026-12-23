/* Declarations the open header tree lacks, forced into every C and Objective-C file of the framework (BSD-2-Clause). */
#pragma once
#include <CoreFoundation/CoreFoundation.h>
#ifdef __cplusplus
extern "C" {
#endif
extern const CFStringRef kCFURLIsApplicationKey;
CFURLRef CFCopyHomeDirectoryURL(void);
#ifdef __cplusplus
}
#endif

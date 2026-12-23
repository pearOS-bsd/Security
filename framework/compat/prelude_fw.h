/* Declarations the open header tree lacks, forced into every C and Objective-C file of the framework (BSD-2-Clause). */
#pragma once
#include <CoreFoundation/CoreFoundation.h>
#include <AvailabilityMacros.h>
#ifndef AVAILABLE_MAC_OS_X_VERSION_10_15_AND_LATER
#define AVAILABLE_MAC_OS_X_VERSION_10_15_AND_LATER
#endif
#ifdef __cplusplus
extern "C" {
#endif
extern const CFStringRef kCFURLIsApplicationKey;
CFURLRef CFCopyHomeDirectoryURL(void);
#ifdef __cplusplus
}
#endif

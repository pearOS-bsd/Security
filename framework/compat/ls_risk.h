/* LaunchServices' private risk category keys and CFURLPriv.h's bookmark option, for policyengine.cpp.  The key strings are not verified against
 * macOS (private header, no exported symbol); a wrong value only makes a document assessment answer "Insufficient Context".  BSD-2-Clause. */
#pragma once
#include <CoreFoundation/CoreFoundation.h>
#define kLSDownloadRiskCategoryKey			CFSTR("LSDownloadRiskCategoryKey")
#define kLSRiskCategorySafe				CFSTR("LSRiskCategorySafe")
#define kLSRiskCategoryNeutral				CFSTR("LSRiskCategoryNeutral")
#define kLSRiskCategoryUnknown				CFSTR("LSRiskCategoryUnknown")
#define kLSRiskCategoryMayContainUnsafeExecutable	CFSTR("LSRiskCategoryMayContainUnsafeExecutable")
#define kCFURLBookmarkCreationDoNotIncludeSandboxExtensionsMask (1UL << 29)

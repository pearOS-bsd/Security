/* SPDX-License-Identifier: BSD-2-Clause.  Ours: what pam_opendirectory (upstream/apple-pam_modules) needs from ConfigurationProfiles (linked weakly on the Mac: absent, the functions are null). */
#pragma once
#include <CoreFoundation/CoreFoundation.h>
extern Boolean CP_SupportsBootstrapToken(void) __attribute__((weak_import));
#ifdef __OBJC__
@class NSString, NSDictionary;
extern NSString *CP_GetBootstrapTokenWithOptions(NSDictionary *, CFErrorRef *) __attribute__((weak_import));
#endif

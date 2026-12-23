/* SPDX-License-Identifier: BSD-2-Clause (our declarations; secd includes it for LA option keys it does not use here) */
#pragma once
#include <CoreFoundation/CoreFoundation.h>

#include <dlfcn.h>
/* authd's own binary does not link LocalAuthentication: the calls are looked up at the first use (the framework may be missing: then there is no LA context, as on a Mac without it) */
static inline void *pear_la_sym(const char *name) {
	static void *lib; if (!lib) lib = dlopen("/System/Library/Frameworks/LocalAuthentication.framework/LocalAuthentication", RTLD_LAZY | RTLD_LOCAL);
	return lib ? dlsym(lib, name) : (void *)0;
}
static inline CFDataRef LACopyCredential(CFTypeRef context, int type, CFErrorRef *error) {
	CFDataRef (*f)(CFTypeRef, int, CFErrorRef *) = pear_la_sym("LACopyCredential"); return f ? f(context, type, error) : (CFDataRef)0; }
static inline CFDictionaryRef LACopyResultOfPolicyEvaluation(CFTypeRef context, int policy, CFDictionaryRef options, CFErrorRef *error) {
	CFDictionaryRef (*f)(CFTypeRef, int, CFDictionaryRef, CFErrorRef *) = pear_la_sym("LACopyResultOfPolicyEvaluation"); return f ? f(context, policy, options, error) : (CFDictionaryRef)0; }
static inline CFTypeRef LACreateNewContextWithACMContextInSession(uid_t uid, CFDataRef externalizedContext, CFErrorRef *error) {
	CFTypeRef (*f)(uid_t, CFDataRef, CFErrorRef *) = pear_la_sym("LACreateNewContextWithACMContextInSession"); return f ? f(uid, externalizedContext, error) : (CFTypeRef)0; }
/* values of LAPublicDefines.h / LAPrivateDefines.h.  NOT verified against the Mac's headers (not available); only the smart-card/sheet path with a LocalAuthentication context uses them,
   and pearOS has no coreauthd to produce such a context (docs development/AUTHD.md, open items) */
enum { kLAPolicyDeviceOwnerAuthentication = 2 };
enum { kLAOptionNotInteractive = 1 };
enum { kLACredentialTypeExtractablePasscode = 5 };

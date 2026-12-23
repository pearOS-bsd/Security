/* SPDX-License-Identifier: BSD-2-Clause
 * What secd (upstream/apple-Security, built unmodified) calls and pearOS does not have: analytics, the platform feature flags, the hardware AES key, the access
 * control module (biometrics, no Secure Enclave here) and the MobileKeyBag restore.  Each answer is the one of a Mac where the thing is off or absent. */
#include <CoreFoundation/CoreFoundation.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *pool);

void SecAutoreleaseInvokeWithPool(void (^block)(void)) { void *p = objc_autoreleasePoolPush(); block(); objc_autoreleasePoolPop(p); }
bool SecPLShouldLogRegisteredEvent(CFStringRef event) { (void)event; return false; }
void SecPLLogRegisteredEvent(CFStringRef event, CFDictionaryRef dict) { (void)event; (void)dict; }
void SecDbStorageStatsReportMetrics(void) {}
bool _SecSystemKeychainAlwaysIsEnabled(void) { return false; }	/* feature flag SecSystemKeychainAlways: off (the default) */
bool _SecDebVerboseDatabaseLoggingIsEnabled(void) { return false; }	/* feature flag: off */
bool hwaes_key_available(void) { return false; }			/* a hardware AES key exists on Apple silicon (the UID key); not here */
/* the length of an uncompressed public point, the only use in server.c is ccec_cp_256() */
size_t ccec_export_pub_size_cp(const void *cp) { (void)cp; return 65; }
/* the keychain analytics of Apple (SecItemAttrLogger.m, CoreAnalytics): not there */
void reportQueryAccessStructure(CFDictionaryRef query, CFDictionaryRef attrs, const char *operation, void *client, CFStringRef accessGroup, double start, double end,
	int64_t resultCount, int64_t resultSize, CFErrorRef error) {
	(void)query; (void)attrs; (void)operation; (void)client; (void)accessGroup; (void)start; (void)end; (void)resultCount; (void)resultSize; (void)error;
}
/* ACMLib: access control contexts (Touch ID, Face ID, passcode prompts): "no such context" */
void *ACMContextCreateWithExternalForm(const void *bytes, size_t length) { (void)bytes; (void)length; return NULL; }
int ACMContextRemovePassphraseCredentialsByPurposeAndScope(void *ctx, int purpose, int scope) { (void)ctx; (void)purpose; (void)scope; return -1; }
int ACMContextDelete(void *ctx, bool keep) { (void)ctx; (void)keep; return -1; }
/* the memory watchdog of secd (SecdWatchdog.m, kills it over a limit) and the keychain control XPC endpoint (SFKeychainControlManager.m, for the Passwords UI): not built */
void SecdLoadWatchDog(void) {}
void *SecServerCreateKeychainControlEndpoint(void) { return NULL; }

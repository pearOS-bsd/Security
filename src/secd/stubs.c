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
void SecPLDisable(void) {}	/* securityd_system: no PowerLog (nothing logs without it) */
void SecPLLogRegisteredEvent(CFStringRef event, CFDictionaryRef dict) { (void)event; (void)dict; }
void SecDbStorageStatsReportMetrics(void) {}
bool _SecSystemKeychainAlwaysIsEnabled(void) { return false; }	/* feature flag SecSystemKeychainAlways: off (the default) */
bool _SecDebVerboseDatabaseLoggingIsEnabled(void) { return false; }	/* feature flag: off */
/* secd only uses it to choose the database file name (use_hwaes: keychain-2.db, else keychain-2-debug.db).  macOS 26.7.2 on the x86_64 VM (no Secure Enclave) keeps the user
 * keychain in ~/Library/Keychains/<host uuid>/keychain-2.db (observed), so the answer is yes; no hardware key is touched. */
bool hwaes_key_available(void) { return true; }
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
/* PEAROS_CRASHBT=1: print a symbolised backtrace of the faulting thread on SIGSEGV/SIGBUS/SIGILL/SIGABRT (there are no core files under darwinator) */
#include <signal.h>
#include <execinfo.h>
#include <stdlib.h>
#include <unistd.h>
static void crashbt(int sig) {
	void *frames[64]; int n = backtrace(frames, 64);
	char msg[64]; int l = snprintf(msg, sizeof msg, "secd: signal %d\n", sig); (void)!write(2, msg, (size_t)l);
	backtrace_symbols_fd(frames, n, 2);
	_exit(128 + sig);
}
__attribute__((constructor)) static void crashbt_install(void) {
	if (!getenv("PEAROS_CRASHBT")) return;
	struct sigaction sa; sa.sa_handler = crashbt; sigemptyset(&sa.sa_mask); sa.sa_flags = 0;
	sigaction(SIGSEGV, &sa, NULL); sigaction(SIGBUS, &sa, NULL); sigaction(SIGILL, &sa, NULL); sigaction(SIGABRT, &sa, NULL);
}

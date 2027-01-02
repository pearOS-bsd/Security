/* SPDX-License-Identifier: BSD-2-Clause
 * keychaincheck [USER PASSWORD]: one pass over what the keychain daemons serve, for the boot test of an image and for desktopcheck.sh.  A daemon that aborts or is
 * missing makes its call fail: one line per call that does not answer as on macOS, then "keychaincheck: OK" or "keychaincheck: FAIL n", exit 0 or 1.
 *   file keychain (securityd): create, add, find, change, lock, wrong password, unlock, delete
 *   data protection keychain (secd): add, find, update, delete (the program needs an application-identifier and keychain-access-groups, iso/entitlements/keychaincheck.plist)
 *   authorization (authd): a right with no credentials; with USER PASSWORD (an administrator, test VMs only) also a wrong and the right password (checkpw, PAM, opendirectoryd)
 * Nothing stays behind: the keychain file and the item are deleted. */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <Security/Authorization.h>
#include <Security/AuthorizationTags.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static int bad;

static void expect(const char *what, OSStatus got, OSStatus want) {
	if (got != want) { printf("keychaincheck: %s: %d, expected %d\n", what, (int)got, (int)want); bad++; }
	fflush(stdout);
}

static int same(const void *data, size_t len, const char *want) { return data && len == strlen(want) && !memcmp(data, want, len); }

static void file_keychain(void) {
	char path[1024];
	const char *home = getenv("HOME"), *pw = "kcpass";
	SecKeychainRef kc = NULL;
	SecKeychainItemRef item = NULL;
	UInt32 len = 0;
	void *data = NULL;
	snprintf(path, sizeof path, "%s/Library/Keychains/keychaincheck-%d.keychain", home ? home : "/tmp", (int)getpid());
	SecKeychainSetUserInteractionAllowed(false);
	expect("SecKeychainCreate", SecKeychainCreate(path, (UInt32)strlen(pw), pw, false, NULL, &kc), errSecSuccess);
	if (!kc) return;
	expect("SecKeychainAddGenericPassword", SecKeychainAddGenericPassword(kc, 6, "pearos", 6, "tester", 6, "secret", NULL), errSecSuccess);
	expect("SecKeychainFindGenericPassword", SecKeychainFindGenericPassword(kc, 6, "pearos", 6, "tester", &len, &data, &item), errSecSuccess);
	if (!same(data, len, "secret")) expect("the file keychain's secret", -1, 0);
	if (data) SecKeychainItemFreeContent(NULL, data);
	if (item) expect("SecKeychainItemModifyAttributesAndData", SecKeychainItemModifyAttributesAndData(item, NULL, 7, "secret2"), errSecSuccess);
	expect("SecKeychainLock", SecKeychainLock(kc), errSecSuccess);
	expect("SecKeychainUnlock (wrong password)", SecKeychainUnlock(kc, 5, "wrong", true), errSecAuthFailed);
	expect("SecKeychainUnlock", SecKeychainUnlock(kc, (UInt32)strlen(pw), pw, true), errSecSuccess);
	data = NULL; len = 0;
	expect("SecKeychainFindGenericPassword after unlock", SecKeychainFindGenericPassword(kc, 6, "pearos", 6, "tester", &len, &data, NULL), errSecSuccess);
	if (!same(data, len, "secret2")) expect("the changed secret", -1, 0);
	if (data) SecKeychainItemFreeContent(NULL, data);
	if (item) expect("SecKeychainItemDelete", SecKeychainItemDelete(item), errSecSuccess);
	expect("SecKeychainFindGenericPassword after delete", SecKeychainFindGenericPassword(kc, 6, "pearos", 6, "tester", NULL, NULL, NULL), errSecItemNotFound);
	expect("SecKeychainDelete", SecKeychainDelete(kc), errSecSuccess);
}

static CFMutableDictionaryRef item_query(void) {
	CFMutableDictionaryRef q = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
	CFDictionarySetValue(q, kSecAttrService, CFSTR("pearos-keychaincheck"));
	CFDictionarySetValue(q, kSecAttrAccount, CFSTR("tester"));
	CFDictionarySetValue(q, kSecUseDataProtectionKeychain, kCFBooleanTrue);
	return q;
}

static void copy_is(const char *what, const char *want) {
	CFMutableDictionaryRef q = item_query();
	CFTypeRef out = NULL;
	CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
	expect(what, SecItemCopyMatching(q, &out), errSecSuccess);
	if (out && !same(CFDataGetBytePtr(out), (size_t)CFDataGetLength(out), want)) expect("the item's secret", -1, 0);
	if (out) CFRelease(out);
	CFRelease(q);
}

static void data_protection_keychain(void) {
	CFMutableDictionaryRef q = item_query(), change = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFDataRef one = CFDataCreate(NULL, (const UInt8 *)"secret", 6), two = CFDataCreate(NULL, (const UInt8 *)"secret2", 7);
	SecItemDelete(q);	/* one left by a run that was cut short */
	CFDictionarySetValue(q, kSecValueData, one);
	expect("SecItemAdd", SecItemAdd(q, NULL), errSecSuccess);
	CFDictionaryRemoveValue(q, kSecValueData);
	copy_is("SecItemCopyMatching", "secret");
	CFDictionarySetValue(change, kSecValueData, two);
	expect("SecItemUpdate", SecItemUpdate(q, change), errSecSuccess);
	copy_is("SecItemCopyMatching after update", "secret2");
	expect("SecItemDelete", SecItemDelete(q), errSecSuccess);
	expect("SecItemCopyMatching after delete", SecItemCopyMatching(q, NULL), errSecItemNotFound);
	CFRelease(one); CFRelease(two); CFRelease(change); CFRelease(q);
}

static OSStatus ask(AuthorizationRef ref, const char *right, const char *user, const char *pass) {
	AuthorizationItem it = { right, 0, NULL, 0 };
	AuthorizationRights rights = { 1, &it };
	AuthorizationItem env[2] = { { kAuthorizationEnvironmentUsername, user ? strlen(user) : 0, (void *)user, 0 }, { kAuthorizationEnvironmentPassword, pass ? strlen(pass) : 0, (void *)pass, 0 } };
	AuthorizationEnvironment e = { 2, env };
	return AuthorizationCopyRights(ref, &rights, user ? &e : kAuthorizationEmptyEnvironment,
		kAuthorizationFlagExtendRights | (user ? kAuthorizationFlagInteractionAllowed : 0), NULL);
}

static void authorization(const char *user, const char *pass) {
	const char *right = "com.apple.app-sandbox.set-attributes";	/* an administrator's password, asked of checkpw */
	AuthorizationRef ref = NULL;
	expect("AuthorizationCreate", AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment, kAuthorizationFlagDefaults, &ref), errAuthorizationSuccess);
	if (!ref) return;
	expect("AuthorizationCopyRights (no credentials)", ask(ref, right, NULL, NULL), errAuthorizationInteractionNotAllowed);
	if (user) {
		expect("AuthorizationCopyRights (wrong password)", ask(ref, right, user, "not-the-password"), errAuthorizationDenied);
		expect("AuthorizationCopyRights (the password)", ask(ref, right, user, pass), errAuthorizationSuccess);
	}
	AuthorizationFree(ref, kAuthorizationFlagDestroyRights);
}

int main(int argc, char **argv) {
	file_keychain();
	data_protection_keychain();
	authorization(argc > 2 ? argv[1] : NULL, argc > 2 ? argv[2] : NULL);
	if (bad) printf("keychaincheck: FAIL %d\n", bad);
	else printf("keychaincheck: OK\n");
	return bad != 0;
}

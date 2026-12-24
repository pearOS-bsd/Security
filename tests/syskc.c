/* syskc: the system keychain (/Library/Keychains/System.keychain, unlocked by securityd with /var/db/SystemKey) through the system's Security.framework, as root:
 * the domain's default, its status, add / find / delete an item.  Same program on macOS and pearOS.   SPDX-License-Identifier: BSD-2-Clause */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdio.h>
#include <string.h>
int main(void) {
	SecKeychainRef kc = NULL;
	OSStatus st = SecKeychainCopyDomainDefault(kSecPreferencesDomainSystem, &kc);
	printf("system default: %d\n", (int)st);
	if (st) return 1;
	char path[1024]; UInt32 n = sizeof path;
	st = SecKeychainGetPath(kc, &n, path);
	printf("path: %d %s\n", (int)st, st ? "" : path);
	SecKeychainStatus ks = 0;
	st = SecKeychainGetStatus(kc, &ks);
	printf("status: %d unlocked %d readable %d writable %d\n", (int)st, !!(ks & kSecUnlockStateStatus), !!(ks & kSecReadPermStatus), !!(ks & kSecWritePermStatus));
	st = SecKeychainUnlock(kc, 0, NULL, false);
	printf("unlock: %d\n", (int)st);
	static const char svc[] = "pearos.syskc.test", acct[] = "root";
	SecKeychainItemRef item = NULL;
	UInt32 len = 0; void *data = NULL;
	if (!SecKeychainFindGenericPassword(kc, sizeof svc - 1, svc, sizeof acct - 1, acct, NULL, NULL, &item)) { SecKeychainItemDelete(item); CFRelease(item); item = NULL; }
	st = SecKeychainAddGenericPassword(kc, sizeof svc - 1, svc, sizeof acct - 1, acct, 6, "secret", NULL);
	printf("add: %d\n", (int)st);
	st = SecKeychainFindGenericPassword(kc, sizeof svc - 1, svc, sizeof acct - 1, acct, &len, &data, &item);
	printf("find: %d %.*s\n", (int)st, (int)len, data ? (char *)data : "");
	if (data) SecKeychainItemFreeContent(NULL, data);
	if (item) printf("delete: %d\n", (int)SecKeychainItemDelete(item));
	/* a locked system keychain is unlocked by securityd with /var/db/SystemKey when it is needed: no SecKeychainUnlock first */
	printf("lock: %d\n", (int)SecKeychainLock(kc));
	item = NULL;
	st = SecKeychainAddGenericPassword(kc, sizeof svc - 1, svc, sizeof acct - 1, acct, 6, "secret", &item);
	printf("add after lock: %d\n", (int)st);
	st = SecKeychainGetStatus(kc, &ks);
	printf("status: %d unlocked %d\n", (int)st, !!(ks & kSecUnlockStateStatus));
	if (item) printf("delete: %d\n", (int)SecKeychainItemDelete(item));
	return 0;
}

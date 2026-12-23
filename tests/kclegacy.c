/* kclegacy PATH: the legacy file keychain API (SecKeychain*, talks to com.apple.SecurityServer) end to end.

 * create a keychain file, add a generic password, find it, lock, unlock, wrong password, delete.  One line per step: "step: status".
 * The same program runs on macOS (securityd) and on pearOS (our securityd); the outputs are compared.  SPDX-License-Identifier: BSD-2-Clause */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static int bad;
static void step(const char *name, OSStatus st) { printf("%s: %d\n", name, (int)st); fflush(stdout); }

int main(int argc, char **argv) {
	const char *path = argc > 1 ? argv[1] : "/tmp/pearos-kclegacy.keychain";
	const char *pw = "kcpass";
	SecKeychainRef kc = NULL;
	OSStatus st;
	if (argc > 2 && !strcmp(argv[2], "check")) {	/* open a keychain file that another securityd made, unlock it with the password, read the item */
		st = SecKeychainOpen(path, &kc); step("SecKeychainOpen", st);
		st = SecKeychainUnlock(kc, (UInt32)strlen(pw), pw, true); step("SecKeychainUnlock", st);
		UInt32 l = 0; void *d = NULL;
		SecKeychainItemRef it = NULL;	/* the item and its attributes: no secret is read, so the item's ACL (it names the program that made it) does not ask */
		st = SecKeychainFindGenericPassword(kc, 6, "pearos", 6, "tester", NULL, NULL, &it); step("SecKeychainFindGenericPassword (item only)", st);
		SecKeychainAttribute at = { kSecAccountItemAttr, 0, NULL }; SecKeychainAttributeList al = { 1, &at };
		if (!st && !(st = SecKeychainItemCopyContent(it, NULL, &al, NULL, NULL))) printf("account: %.*s\n", (int)at.length, (char *)at.data);
		else if (!st) step("SecKeychainItemCopyContent", st);
		st = SecKeychainFindGenericPassword(kc, 6, "pearos", 6, "tester", &l, &d, NULL); step("SecKeychainFindGenericPassword (secret)", st);
		if (!st) printf("value: %.*s\n", (int)l, (char *)d);
		return 0;
	}
	int keep = argc > 2 && !strcmp(argv[2], "keep");	/* leave the file for a check by the other system */
	unlink(path);
	st = SecKeychainCreate(path, (UInt32)strlen(pw), pw, false, NULL, &kc);
	step("SecKeychainCreate", st);
	if (st || !kc) return 1;
	SecKeychainStatus ks = 0;
	st = SecKeychainGetStatus(kc, &ks); printf("status bits: %s\n", (ks & kSecUnlockStateStatus) ? "unlocked" : "locked"); step("SecKeychainGetStatus", st);
	st = SecKeychainAddGenericPassword(kc, 6, "pearos", 6, "tester", 6, "secret", NULL); step("SecKeychainAddGenericPassword", st);
	UInt32 len = 0; void *data = NULL; SecKeychainItemRef item = NULL;
	st = SecKeychainFindGenericPassword(kc, 6, "pearos", 6, "tester", &len, &data, &item); step("SecKeychainFindGenericPassword", st);
	if (!st) printf("value: %.*s (%u bytes)\n", (int)len, (char *)data, (unsigned)len);
	if (data) SecKeychainItemFreeContent(NULL, data);
	st = SecKeychainLock(kc); step("SecKeychainLock", st);
	ks = 0; SecKeychainGetStatus(kc, &ks); printf("status bits: %s\n", (ks & kSecUnlockStateStatus) ? "unlocked" : "locked");
	st = SecKeychainUnlock(kc, 5, "wrong", true); step("SecKeychainUnlock(wrong password)", st);
	st = SecKeychainUnlock(kc, (UInt32)strlen(pw), pw, true); step("SecKeychainUnlock", st);
	data = NULL; len = 0;
	st = SecKeychainFindGenericPassword(kc, 6, "pearos", 6, "tester", &len, &data, NULL); step("SecKeychainFindGenericPassword after unlock", st);
	if (!st) printf("value: %.*s\n", (int)len, (char *)data);
	if (!keep) { st = SecKeychainDelete(kc); step("SecKeychainDelete", st); }
	printf("file left: %s\n", access(path, F_OK) == 0 ? "yes" : "no");
	return 0;
}

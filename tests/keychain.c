/* keychain add|get|delete [value]: one generic password item (service pearos-test) in the data protection keychain (secd). */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdio.h>
#include <string.h>

static CFMutableDictionaryRef query(void) {
	CFMutableDictionaryRef q = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
	CFDictionarySetValue(q, kSecAttrService, CFSTR("pearos-test"));
	CFDictionarySetValue(q, kSecAttrAccount, CFSTR("tester"));
	CFDictionarySetValue(q, kSecUseDataProtectionKeychain, kCFBooleanTrue);
	return q;
}

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	CFMutableDictionaryRef q = query();
	OSStatus st;
	if (!strcmp(argv[1], "add")) {
		const char *v = argc > 2 ? argv[2] : "secret";
		CFDataRef d = CFDataCreate(NULL, (const UInt8 *)v, (CFIndex)strlen(v));
		CFDictionarySetValue(q, kSecValueData, d);
		st = SecItemAdd(q, NULL);
		printf("SecItemAdd: %d\n", (int)st);
	} else if (!strcmp(argv[1], "get")) {
		CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
		CFTypeRef out = NULL;
		st = SecItemCopyMatching(q, &out);
		printf("SecItemCopyMatching: %d\n", (int)st);
		if (!st && out) printf("value: %.*s\n", (int)CFDataGetLength(out), CFDataGetBytePtr(out));
	} else {
		st = SecItemDelete(q);
		printf("SecItemDelete: %d\n", (int)st);
	}
	return st ? 1 : 0;
}

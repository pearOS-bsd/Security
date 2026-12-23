/* kcycle [-g group] [-l]: one generic password item through Security.framework's SecItem API (the data protection keychain: secd): add, copy (data + attributes),
 * add again (duplicate), update, copy, delete, copy.  Prints the status of each step, one line each, for a diff between a Mac and pearOS.
 * -l: the legacy file keychain (no kSecUseDataProtectionKeychain; securityd), -g group: kSecAttrAccessGroup.  Build: clang kcycle.c -framework Security -framework CoreFoundation */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdio.h>
#include <string.h>

static const char *group = NULL;
static int legacy = 0;
static int sysk = 0;	/* -S: kSecUseSystemKeychainAlways (the system keychain: securityd_system, /Library/Keychains/system-keychain-2.db) */
extern const CFStringRef kSecUseSystemKeychainAlways;
static char only = 0;	/* -a: add only, -c: copy only (attributes + data), -d: delete only: for runs that must survive a restart of secd */

static CFMutableDictionaryRef query(void) {
	CFMutableDictionaryRef q = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
	CFDictionarySetValue(q, kSecAttrService, CFSTR("pearos-kcycle"));
	CFDictionarySetValue(q, kSecAttrAccount, CFSTR("tester"));
	if (!legacy) CFDictionarySetValue(q, kSecUseDataProtectionKeychain, kCFBooleanTrue);
	if (sysk) CFDictionarySetValue(q, kSecUseSystemKeychainAlways, kCFBooleanTrue);
	if (group) { CFStringRef g = CFStringCreateWithCString(NULL, group, kCFStringEncodingUTF8); CFDictionarySetValue(q, kSecAttrAccessGroup, g); CFRelease(g); }
	return q;
}
static CFDataRef data(const char *s) { return CFDataCreate(NULL, (const UInt8 *)s, (CFIndex)strlen(s)); }
static void show(const char *step, OSStatus st, CFTypeRef out) {
	printf("%-12s %d", step, (int)st);
	if (out && CFGetTypeID(out) == CFDataGetTypeID()) printf("  value=%.*s", (int)CFDataGetLength(out), CFDataGetBytePtr(out));
	if (out && CFGetTypeID(out) == CFDictionaryGetTypeID()) {
		CFDictionaryRef d = out; CFStringRef svc = CFDictionaryGetValue(d, kSecAttrService), grp = CFDictionaryGetValue(d, kSecAttrAccessGroup);
		CFDataRef v = CFDictionaryGetValue(d, kSecValueData); char b[128] = "", g[128] = "";
		if (svc) CFStringGetCString(svc, b, sizeof b, kCFStringEncodingUTF8);
		if (grp) CFStringGetCString(grp, g, sizeof g, kCFStringEncodingUTF8);
		printf("  service=%s group=%s value=%.*s has-cdat=%d has-mdat=%d", b, g, v ? (int)CFDataGetLength(v) : 0, v ? (const char *)CFDataGetBytePtr(v) : "",
			CFDictionaryContainsKey(d, kSecAttrCreationDate), CFDictionaryContainsKey(d, kSecAttrModificationDate));
	}
	printf("\n");
	if (out) CFRelease(out);
}
static OSStatus copy(const char *step) {
	CFMutableDictionaryRef q = query(); CFTypeRef out = NULL;
	CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
	OSStatus st = SecItemCopyMatching(q, &out); show(step, st, out); CFRelease(q); return st;
}
int main(int argc, char **argv) {
	for (int i = 1; i < argc; i++) { if (!strcmp(argv[i], "-g") && i + 1 < argc) group = argv[++i]; else if (!strcmp(argv[i], "-l")) legacy = 1; else if (!strcmp(argv[i], "-S")) sysk = 1; else if (!strcmp(argv[i], "-a")) only = 'a'; else if (!strcmp(argv[i], "-c")) only = 'c'; else if (!strcmp(argv[i], "-d")) only = 'd'; }
	CFMutableDictionaryRef q; OSStatus st; CFTypeRef out;
	if (only) {
		q = query();
		if (only == 'a') { CFDictionarySetValue(q, kSecValueData, data("persistent-secret")); st = SecItemAdd(q, NULL); show("add", st, NULL); }
		else if (only == 'd') { st = SecItemDelete(q); show("delete", st, NULL); }
		CFRelease(q);
		if (only == 'c') copy("copy");
		return 0;
	}
	q = query(); SecItemDelete(q); CFRelease(q);		/* a clean start (status not shown) */
	q = query(); CFDictionarySetValue(q, kSecValueData, data("secret-1")); st = SecItemAdd(q, NULL); show("add", st, NULL); CFRelease(q);
	copy("copy");
	q = query(); CFDictionarySetValue(q, kSecValueData, data("secret-1")); st = SecItemAdd(q, NULL); show("add-again", st, NULL); CFRelease(q);
	q = query(); CFDictionarySetValue(q, kSecReturnAttributes, kCFBooleanTrue); CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue); out = NULL;
	st = SecItemCopyMatching(q, &out); show("copy-attrs", st, out); CFRelease(q);
	q = query(); CFMutableDictionaryRef u = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFDictionarySetValue(u, kSecValueData, data("secret-2")); st = SecItemUpdate(q, u); show("update", st, NULL); CFRelease(q); CFRelease(u);
	copy("copy-2");
	q = query(); st = SecItemDelete(q); show("delete", st, NULL); CFRelease(q);
	copy("copy-gone");
	q = query(); st = SecItemDelete(q); show("delete-gone", st, NULL); CFRelease(q);
	return 0;
}

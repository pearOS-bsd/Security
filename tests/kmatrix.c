/* kmatrix: the data protection keychain through Security.framework in many shapes, one status line each, for a diff between a Mac and pearOS (same output expected).
 * Accessibility classes (every kSecAttrAccessible value: AKS classes 6..12), access control flags (the ACM paths of secd: user presence, passcode, biometry, and / or, no UI),
 * internet password, a permanent EC key (SecKeyCreateRandomKey: AKS reference keys), persistent references, match limits, attribute updates, synchronizable items.
 * Sign it with tests/kcycle.entitlements (group pearos.kcycle), as kcycle.  Build: clang kmatrix.c -framework Security -framework CoreFoundation */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdio.h>
#include <string.h>

static CFMutableDictionaryRef base(CFTypeRef cls, const char *account) {
	CFMutableDictionaryRef q = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFStringRef a = CFStringCreateWithCString(NULL, account, kCFStringEncodingUTF8);
	CFDictionarySetValue(q, kSecClass, cls);
	if (cls == kSecClassInternetPassword) { CFDictionarySetValue(q, kSecAttrServer, CFSTR("example.pearos.test")); CFDictionarySetValue(q, kSecAttrProtocol, kSecAttrProtocolHTTPS); CFDictionarySetValue(q, kSecAttrPort, (CFTypeRef)CFSTR("")); CFDictionaryRemoveValue(q, kSecAttrPort); }
	else CFDictionarySetValue(q, kSecAttrService, CFSTR("pearos-kmatrix"));
	CFDictionarySetValue(q, kSecAttrAccount, a);
	CFDictionarySetValue(q, kSecUseDataProtectionKeychain, kCFBooleanTrue);
	CFDictionarySetValue(q, kSecAttrAccessGroup, CFSTR("pearos.kcycle"));
	CFRelease(a); return q;
}
static CFDataRef data(const char *s) { return CFDataCreate(NULL, (const UInt8 *)s, (CFIndex)strlen(s)); }
static void line(const char *name, OSStatus st, const char *extra) { fflush(stdout); printf("%-34s %d%s%s\n", name, (int)st, extra && *extra ? "  " : "", extra ? extra : ""); fflush(stdout); }
static OSStatus del(CFTypeRef cls, const char *account) { CFMutableDictionaryRef q = base(cls, account); OSStatus s = SecItemDelete(q); CFRelease(q); return s; }
static CFStringRef accessible_name(CFTypeRef a) { return a ? CFRetain(a) : CFSTR("-"); }

struct acc { const char *name; CFTypeRef *value; };
int main(int argc, char **argv) {
	int only_acl_create = argc > 1 && !strcmp(argv[1], "-n");	/* -n: no item with access control is added (a Mac may ask the user) */
	struct acc accs[] = { { "WhenUnlocked", (CFTypeRef *)&kSecAttrAccessibleWhenUnlocked }, { "AfterFirstUnlock", (CFTypeRef *)&kSecAttrAccessibleAfterFirstUnlock },
		{ "Always", (CFTypeRef *)&kSecAttrAccessibleAlways }, { "WhenPasscodeSetThisDeviceOnly", (CFTypeRef *)&kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly },
		{ "WhenUnlockedThisDeviceOnly", (CFTypeRef *)&kSecAttrAccessibleWhenUnlockedThisDeviceOnly }, { "AfterFirstUnlockThisDeviceOnly", (CFTypeRef *)&kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly },
		{ "AlwaysThisDeviceOnly", (CFTypeRef *)&kSecAttrAccessibleAlwaysThisDeviceOnly } };
	char name[96], extra[160];
	{ CFMutableDictionaryRef c = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);	/* a clean start: every item of the test's service and group (status not shown) */
	  CFDictionarySetValue(c, kSecClass, kSecClassGenericPassword); CFDictionarySetValue(c, kSecAttrService, CFSTR("pearos-kmatrix")); CFDictionarySetValue(c, kSecUseDataProtectionKeychain, kCFBooleanTrue);
	  CFDictionarySetValue(c, kSecAttrAccessGroup, CFSTR("pearos.kcycle")); CFDictionarySetValue(c, kSecAttrSynchronizable, kSecAttrSynchronizableAny); SecItemDelete(c); CFRelease(c); }
	/* 1. every accessibility class: add, copy the secret and the accessible attribute, delete */
	for (size_t i = 0; i < sizeof accs / sizeof accs[0]; i++) {
		CFMutableDictionaryRef q; OSStatus st; CFTypeRef out = NULL;
		del(kSecClassGenericPassword, accs[i].name);
		q = base(kSecClassGenericPassword, accs[i].name); CFDictionarySetValue(q, kSecAttrAccessible, *accs[i].value); CFDictionarySetValue(q, kSecValueData, data("v1"));
		st = SecItemAdd(q, NULL); snprintf(name, sizeof name, "acc/%s/add", accs[i].name); line(name, st, ""); CFRelease(q);
		q = base(kSecClassGenericPassword, accs[i].name); CFDictionarySetValue(q, kSecReturnAttributes, kCFBooleanTrue); CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue); out = NULL;
		st = SecItemCopyMatching(q, &out); extra[0] = 0;
		if (st == 0 && out) { CFDictionaryRef d = out; CFTypeRef ac = CFDictionaryGetValue(d, kSecAttrAccessible); CFDataRef v = CFDictionaryGetValue(d, kSecValueData); char b[64] = "";
			if (ac && CFGetTypeID(ac) == CFStringGetTypeID()) CFStringGetCString(ac, b, sizeof b, kCFStringEncodingUTF8);
			snprintf(extra, sizeof extra, "accessible=%s value=%.*s", b, v ? (int)CFDataGetLength(v) : 0, v ? (const char *)CFDataGetBytePtr(v) : ""); }
		snprintf(name, sizeof name, "acc/%s/copy", accs[i].name); line(name, st, extra); if (out) CFRelease(out); CFRelease(q);
		st = del(kSecClassGenericPassword, accs[i].name); snprintf(name, sizeof name, "acc/%s/delete", accs[i].name); line(name, st, "");
	}
	/* 2. access control flags: the ACM paths.  No UI may be shown (kSecUseAuthenticationUI = Fail via an LAContext-free query): an item that needs a user answers -25308 */
	struct { const char *name; SecAccessControlCreateFlags flags; } acls[] = { { "none", 0 }, { "UserPresence", kSecAccessControlUserPresence }, { "DevicePasscode", kSecAccessControlDevicePasscode },
		{ "BiometryAny", kSecAccessControlBiometryAny }, { "BiometryCurrentSet", kSecAccessControlBiometryCurrentSet }, { "BiometryAny|Or|DevicePasscode", kSecAccessControlBiometryAny | kSecAccessControlOr | kSecAccessControlDevicePasscode },
		{ "BiometryAny|And|DevicePasscode", kSecAccessControlBiometryAny | kSecAccessControlAnd | kSecAccessControlDevicePasscode }, { "Watch", kSecAccessControlWatch }, { "ApplicationPassword", kSecAccessControlApplicationPassword } };
	for (size_t i = 0; i < sizeof acls / sizeof acls[0]; i++) {
		CFErrorRef err = NULL; SecAccessControlRef ac = SecAccessControlCreateWithFlags(NULL, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, acls[i].flags, &err);
		snprintf(name, sizeof name, "acl/%s/create", acls[i].name); line(name, ac ? 0 : (int)(err ? CFErrorGetCode(err) : -1), ""); if (err) CFRelease(err); if (!ac || only_acl_create) continue;
		del(kSecClassGenericPassword, acls[i].name);
		CFMutableDictionaryRef q = base(kSecClassGenericPassword, acls[i].name); CFDictionarySetValue(q, kSecAttrAccessControl, ac); CFDictionarySetValue(q, kSecValueData, data("v1")); CFDictionarySetValue(q, kSecUseAuthenticationUI, kSecUseAuthenticationUIFail);
		OSStatus st = SecItemAdd(q, NULL); snprintf(name, sizeof name, "acl/%s/add", acls[i].name); line(name, st, ""); CFRelease(q);
		q = base(kSecClassGenericPassword, acls[i].name); CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue); CFDictionarySetValue(q, kSecUseAuthenticationUI, kSecUseAuthenticationUIFail); CFTypeRef out = NULL;
		st = SecItemCopyMatching(q, &out); snprintf(name, sizeof name, "acl/%s/copy-no-ui", acls[i].name); line(name, st, ""); if (out) CFRelease(out); CFRelease(q);
		q = base(kSecClassGenericPassword, acls[i].name); CFDictionarySetValue(q, kSecReturnAttributes, kCFBooleanTrue); CFDictionarySetValue(q, kSecUseAuthenticationUI, kSecUseAuthenticationUIFail); out = NULL;
		st = SecItemCopyMatching(q, &out); snprintf(name, sizeof name, "acl/%s/copy-attrs", acls[i].name); line(name, st, ""); if (out) CFRelease(out); CFRelease(q);
		{ CFMutableDictionaryRef dq = base(kSecClassGenericPassword, acls[i].name); CFDictionarySetValue(dq, kSecUseAuthenticationUI, kSecUseAuthenticationUIFail); st = SecItemDelete(dq); CFRelease(dq); } snprintf(name, sizeof name, "acl/%s/delete", acls[i].name); line(name, st, ""); CFRelease(ac);
	}
	/* 3. internet password, synchronizable, persistent reference, match limits, attribute update */
	{ CFMutableDictionaryRef q; OSStatus st; CFTypeRef out = NULL;
	  del(kSecClassInternetPassword, "inet"); q = base(kSecClassInternetPassword, "inet"); CFDictionarySetValue(q, kSecValueData, data("w1")); st = SecItemAdd(q, NULL); line("inet/add", st, ""); CFRelease(q);
	  q = base(kSecClassInternetPassword, "inet"); CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue); st = SecItemCopyMatching(q, &out); line("inet/copy", st, ""); if (out) CFRelease(out); CFRelease(q);
	  del(kSecClassGenericPassword, "sync"); q = base(kSecClassGenericPassword, "sync"); CFDictionarySetValue(q, kSecAttrSynchronizable, kCFBooleanTrue); CFDictionarySetValue(q, kSecValueData, data("s1"));
	  st = SecItemAdd(q, NULL); line("sync/add", st, ""); CFRelease(q);
	  q = base(kSecClassGenericPassword, "sync"); CFDictionarySetValue(q, kSecAttrSynchronizable, kSecAttrSynchronizableAny); CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue); out = NULL;
	  st = SecItemCopyMatching(q, &out); line("sync/copy-any", st, ""); if (out) CFRelease(out); CFRelease(q);
	  q = base(kSecClassGenericPassword, "sync"); CFDictionarySetValue(q, kSecAttrSynchronizable, kSecAttrSynchronizableAny); st = SecItemDelete(q); line("sync/delete-any", st, ""); CFRelease(q);
	  /* persistent reference: add, get the ref, look the item up by it, delete */
	  del(kSecClassGenericPassword, "pref"); q = base(kSecClassGenericPassword, "pref"); CFDictionarySetValue(q, kSecValueData, data("p1")); CFDictionarySetValue(q, kSecReturnPersistentRef, kCFBooleanTrue); out = NULL;
	  st = SecItemAdd(q, &out); line("pref/add", st, out && CFGetTypeID(out) == CFDataGetTypeID() ? "got a data ref" : "no ref"); CFRelease(q);
	  if (out) { q = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks); CFDictionarySetValue(q, kSecValuePersistentRef, out); CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue); CFDictionarySetValue(q, kSecUseDataProtectionKeychain, kCFBooleanTrue);
	    CFTypeRef o2 = NULL; st = SecItemCopyMatching(q, &o2); line("pref/copy-by-ref", st, o2 && CFGetTypeID(o2) == CFDataGetTypeID() && CFDataGetLength(o2) == 2 && !memcmp(CFDataGetBytePtr(o2), "p1", 2) ? "value=p1" : "other"); if (o2) CFRelease(o2); CFRelease(q); CFRelease(out); }
	  del(kSecClassGenericPassword, "pref");
	  /* several items, limit one and all, then an attribute update */
	  del(kSecClassGenericPassword, "m1"); del(kSecClassGenericPassword, "m2"); del(kSecClassGenericPassword, "m3");
	  for (int i = 1; i <= 3; i++) { char a[8]; snprintf(a, sizeof a, "m%d", i); q = base(kSecClassGenericPassword, a); CFDictionarySetValue(q, kSecValueData, data("x")); st = SecItemAdd(q, NULL); snprintf(name, sizeof name, "many/add-%s", a); line(name, st, ""); CFRelease(q); }
	  q = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks); CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword); CFDictionarySetValue(q, kSecAttrService, CFSTR("pearos-kmatrix")); CFDictionarySetValue(q, kSecUseDataProtectionKeychain, kCFBooleanTrue);
	  CFDictionarySetValue(q, kSecAttrAccessGroup, CFSTR("pearos.kcycle")); CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitAll); CFDictionarySetValue(q, kSecReturnAttributes, kCFBooleanTrue); out = NULL;
	  st = SecItemCopyMatching(q, &out); snprintf(extra, sizeof extra, "count=%ld", out && CFGetTypeID(out) == CFArrayGetTypeID() ? (long)CFArrayGetCount(out) : -1L); line("many/copy-all", st, extra); if (out) CFRelease(out);
	  CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitOne); out = NULL; st = SecItemCopyMatching(q, &out); line("many/copy-one", st, out && CFGetTypeID(out) == CFDictionaryGetTypeID() ? "one dictionary" : "other"); if (out) CFRelease(out);
	  CFDictionaryRemoveValue(q, kSecReturnAttributes); CFDictionaryRemoveValue(q, kSecMatchLimit); st = SecItemDelete(q); line("many/delete-all", st, ""); CFRelease(q);
	  q = base(kSecClassGenericPassword, "m1"); CFDictionarySetValue(q, kSecReturnAttributes, kCFBooleanTrue); out = NULL; st = SecItemCopyMatching(q, &out); line("many/copy-gone", st, ""); if (out) CFRelease(out); CFRelease(q);
	  /* update attributes (label, comment) and read them back */
	  del(kSecClassGenericPassword, "upd"); q = base(kSecClassGenericPassword, "upd"); CFDictionarySetValue(q, kSecValueData, data("u1")); CFDictionarySetValue(q, kSecAttrLabel, CFSTR("label-1")); st = SecItemAdd(q, NULL); line("upd/add", st, ""); CFRelease(q);
	  q = base(kSecClassGenericPassword, "upd"); CFMutableDictionaryRef u = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks); CFDictionarySetValue(u, kSecAttrLabel, CFSTR("label-2")); CFDictionarySetValue(u, kSecAttrComment, CFSTR("c2"));
	  st = SecItemUpdate(q, u); line("upd/update", st, ""); CFRelease(u); CFRelease(q);
	  q = base(kSecClassGenericPassword, "upd"); CFDictionarySetValue(q, kSecReturnAttributes, kCFBooleanTrue); out = NULL; st = SecItemCopyMatching(q, &out); extra[0] = 0;
	  if (out) { CFStringRef l = CFDictionaryGetValue(out, kSecAttrLabel), c = CFDictionaryGetValue(out, kSecAttrComment); char lb[32] = "", cb[32] = ""; if (l) CFStringGetCString(l, lb, sizeof lb, kCFStringEncodingUTF8); if (c) CFStringGetCString(c, cb, sizeof cb, kCFStringEncodingUTF8); snprintf(extra, sizeof extra, "label=%s comment=%s", lb, cb); }
	  line("upd/copy", st, extra); if (out) CFRelease(out); CFRelease(q); st = del(kSecClassGenericPassword, "upd"); line("upd/delete", st, ""); }
	/* 4. a permanent EC key (reference keys of the key store), found again by its label, signs and is deleted */
	{ CFErrorRef err = NULL; int bits = 256; CFNumberRef nb = CFNumberCreate(NULL, kCFNumberIntType, &bits);
	  CFMutableDictionaryRef pa = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks), a = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	  CFDictionarySetValue(pa, kSecAttrIsPermanent, kCFBooleanTrue); CFDictionarySetValue(pa, kSecAttrLabel, CFSTR("pearos-kmatrix-key"));
	  CFDictionarySetValue(a, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom); CFDictionarySetValue(a, kSecAttrKeySizeInBits, nb); CFDictionarySetValue(a, kSecPrivateKeyAttrs, pa);
	  CFDictionarySetValue(a, kSecUseDataProtectionKeychain, kCFBooleanTrue); CFDictionarySetValue(a, kSecAttrAccessGroup, CFSTR("pearos.kcycle"));
	  SecKeyRef k = SecKeyCreateRandomKey(a, &err); line("key/create-permanent", k ? 0 : (int)(err ? CFErrorGetCode(err) : -1), ""); if (err) CFRelease(err); err = NULL;
	  if (k) { CFDataRef m = data("message"); CFDataRef sig = SecKeyCreateSignature(k, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, m, &err); line("key/sign", sig ? 0 : (int)(err ? CFErrorGetCode(err) : -1), "");
	    if (sig) { SecKeyRef pub = SecKeyCopyPublicKey(k); Boolean ok = pub && SecKeyVerifySignature(pub, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, m, sig, NULL); line("key/verify", ok ? 0 : 1, ""); if (pub) CFRelease(pub); CFRelease(sig); } if (err) CFRelease(err); CFRelease(k); }
	  CFMutableDictionaryRef q = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks); CFTypeRef out = NULL;
	  CFDictionarySetValue(q, kSecClass, kSecClassKey); CFDictionarySetValue(q, kSecAttrLabel, CFSTR("pearos-kmatrix-key")); CFDictionarySetValue(q, kSecUseDataProtectionKeychain, kCFBooleanTrue); CFDictionarySetValue(q, kSecAttrAccessGroup, CFSTR("pearos.kcycle"));
	  CFDictionarySetValue(q, kSecReturnRef, kCFBooleanTrue); OSStatus st = SecItemCopyMatching(q, &out); line("key/find-by-label", st, ""); if (out) CFRelease(out);
	  CFDictionaryRemoveValue(q, kSecReturnRef); st = SecItemDelete(q); line("key/delete", st, ""); CFRelease(q); CFRelease(a); CFRelease(pa); CFRelease(nb); }
	(void)accessible_name;
	return 0;
}

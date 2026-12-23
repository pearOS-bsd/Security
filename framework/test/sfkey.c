/* SecKey against the Mac's framework and against ours.
 *   sfkey gen                      new RSA 2048 and EC P-256 private keys as "rsa HEX" / "ec HEX" / "peer HEX" lines
 *   sfkey use KEYS SIGDIR ME OTHER  work with the keys of KEYS; what is deterministic is printed, the random signatures go to SIGDIR/ME.* and the ones
 *                                   of SIGDIR/OTHER.* are verified (so each framework checks the other's). */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecKey.h>
#include <Security/SecItem.h>
#include <Security/SecRandom.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* TEST ONLY, never part of the framework: while SecKeyMLKEMKey.m / MLDSA / SecuritydXPCCallback do not build, the dead-stripped test dylib imports
 * these names (SecKey's table of key types); dyld needs them to load.  RSA and EC never call them. */
#define ABSENT(n) void *n(void) { fprintf(stderr, "not built: " #n "\n"); abort(); }
ABSENT(SecKeyCreateKyberPrivateKey) ABSENT(SecKeyCreateKyberPublicKey) ABSENT(SecKeyCreateMLDSAPrivateKey) ABSENT(SecKeyCreateMLDSAPublicKey)
ABSENT(SecKeyCreateMLKEMPrivateKey) ABSENT(SecKeyCreateMLKEMPublicKey)
char absentClass[128] __asm__("_OBJC_CLASS_$_SecuritydXPCCallback");

static void hex(const char *k, CFDataRef d) {
	printf("%s ", k);
	if (!d) printf("(null)");
	else for (CFIndex i = 0; i < CFDataGetLength(d); i++) printf("%02x", CFDataGetBytePtr(d)[i]);
	printf("\n");
}
static void err(const char *k, CFErrorRef e) {
	printf("%s error %ld\n", k, e ? (long)CFErrorGetCode(e) : 0L);
}
static CFDataRef unhex(const char *s) {
	CFMutableDataRef d = CFDataCreateMutable(NULL, 0);
	for (; s[0] && s[1] && s[0] != '\n'; s += 2) {
		unsigned v;
		sscanf(s, "%2x", &v);
		UInt8 b = v;
		CFDataAppendBytes(d, &b, 1);
	}
	return d;
}
static SecKeyRef make(CFDataRef raw, CFStringRef type, CFStringRef cls, CFErrorRef *e) {
	const void *k[] = { kSecAttrKeyType, kSecAttrKeyClass }, *v[] = { type, cls };
	CFDictionaryRef a = CFDictionaryCreate(NULL, k, v, 2, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	return SecKeyCreateWithData(raw, a, e);
}
static SecKeyRef gen(CFStringRef type, int bits, CFErrorRef *e) {
	CFNumberRef n = CFNumberCreate(NULL, kCFNumberIntType, &bits);
	/* the data protection implementation (not CDSA, which needs the MDS databases): kSecUseDataProtectionKeychain, not permanent */
	const void *k[] = { kSecAttrKeyType, kSecAttrKeySizeInBits, kSecUseDataProtectionKeychain }, *v[] = { type, n, kCFBooleanTrue };
	CFDictionaryRef a = CFDictionaryCreate(NULL, k, v, 3, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	return SecKeyCreateRandomKey(a, e);
}
static void save(const char *dir, const char *me, const char *what, CFDataRef d) {
	char p[512];
	snprintf(p, sizeof p, "%s/%s.%s", dir, me, what);
	FILE *f = fopen(p, "wb");
	if (f && d) fwrite(CFDataGetBytePtr(d), 1, CFDataGetLength(d), f);
	if (f) fclose(f);
}
static CFDataRef loadfile(const char *dir, const char *who, const char *what) {
	char p[512];
	static unsigned char b[4096];
	snprintf(p, sizeof p, "%s/%s.%s", dir, who, what);
	FILE *f = fopen(p, "rb");
	if (!f) return NULL;
	size_t n = fread(b, 1, sizeof b, f);
	fclose(f);
	return CFDataCreate(NULL, b, n);
}
int main(int argc, char **argv) {
	Dl_info di;
	fprintf(stderr, "Security from %s\n", dladdr((void *)SecKeyCreateWithData, &di) ? di.dli_fname : "?");
	CFErrorRef e = NULL;
	if (argc > 1 && !strcmp(argv[1], "gen")) {
		SecKeyRef r = gen(kSecAttrKeyTypeRSA, 2048, &e), c = gen(kSecAttrKeyTypeECSECPrimeRandom, 256, &e), p = gen(kSecAttrKeyTypeECSECPrimeRandom, 256, &e);
		if (!r || !c || !p) { printf("made rsa %d ec %d\n", r != NULL, c != NULL); CFShow(e); return 1; }
		hex("rsa", SecKeyCopyExternalRepresentation(r, &e));
		hex("ec", SecKeyCopyExternalRepresentation(c, &e));
		hex("peer", SecKeyCopyExternalRepresentation(p, &e));
		return 0;
	}
	static char line[3][8192];
	FILE *f = fopen(argv[2], "r");
	if (!f) return 2;
	for (int i = 0; i < 3; i++)
		if (!fgets(line[i], sizeof line[i], f)) return 2;
	fclose(f);
	const char *dir = argv[3], *me = argv[4], *other = argv[5];
	CFDataRef msg = CFDataCreate(NULL, (const UInt8 *)"pearOS SecKey differential", 26);
	const struct { const char *name; CFStringRef type; } kt[] = { { "rsa", kSecAttrKeyTypeRSA }, { "ec", kSecAttrKeyTypeECSECPrimeRandom } };
	SecKeyRef priv[2], pub[2];
	for (int i = 0; i < 2; i++) {
		e = NULL;
		priv[i] = make(unhex(strchr(line[i], ' ') + 1), kt[i].type, kSecAttrKeyClassPrivate, &e);
		if (!priv[i]) { err(kt[i].name, e); return 1; }
		pub[i] = SecKeyCopyPublicKey(priv[i]);
		printf("== %s: type id ok %d, block size %zu\n", kt[i].name, CFGetTypeID(priv[i]) == SecKeyGetTypeID(), SecKeyGetBlockSize(priv[i]));
		hex("public", SecKeyCopyExternalRepresentation(pub[i], &e));
		hex("private", SecKeyCopyExternalRepresentation(priv[i], &e));
	}
	const struct { const char *name; int key; SecKeyAlgorithm alg; bool det; } s[] = {
		{ "rsa-pkcs1-sha1", 0, kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA1, true },
		{ "rsa-pkcs1-sha256", 0, kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256, true },
		{ "rsa-pss-sha256", 0, kSecKeyAlgorithmRSASignatureMessagePSSSHA256, false },
		{ "ec-x962-sha256", 1, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, false },
		{ "ec-x962-sha384", 1, kSecKeyAlgorithmECDSASignatureMessageX962SHA384, false },
	};
	printf("== signatures\n");
	for (int i = 0; i < 5; i++) {
		e = NULL;
		CFDataRef sig = SecKeyCreateSignature(priv[s[i].key], s[i].alg, msg, &e);
		if (!sig) { err(s[i].name, e); continue; }
		if (s[i].det) hex(s[i].name, sig);
		printf("%s: own verifies %d\n", s[i].name, SecKeyVerifySignature(pub[s[i].key], s[i].alg, msg, sig, &e));
		save(dir, me, s[i].name, sig);
		CFDataRef o = loadfile(dir, other, s[i].name);
		if (o) printf("%s: the other's verifies %d\n", s[i].name, SecKeyVerifySignature(pub[s[i].key], s[i].alg, msg, o, &e));
		CFDataRef bad = CFDataCreate(NULL, (const UInt8 *)"another message", 15);
		e = NULL;
		bool ok = SecKeyVerifySignature(pub[s[i].key], s[i].alg, bad, sig, &e);
		printf("%s: wrong message %d, code %ld\n", s[i].name, ok, e ? (long)CFErrorGetCode(e) : 0L);
	}
	printf("== encryption\n");
	const struct { const char *name; int key; SecKeyAlgorithm alg; } en[] = {
		{ "rsa-oaep-sha256", 0, kSecKeyAlgorithmRSAEncryptionOAEPSHA256 },
		{ "rsa-pkcs1", 0, kSecKeyAlgorithmRSAEncryptionPKCS1 },
		{ "ecies-cofactor-x963-sha256-aesgcm", 1, kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM },
	};
	for (int i = 0; i < 3; i++) {
		e = NULL;
		CFDataRef c = SecKeyCreateEncryptedData(pub[en[i].key], en[i].alg, msg, &e);
		if (!c) { err(en[i].name, e); continue; }
		CFDataRef p = SecKeyCreateDecryptedData(priv[en[i].key], en[i].alg, c, &e);
		printf("%s: %ld bytes, round trip %d\n", en[i].name, (long)CFDataGetLength(c), p && CFEqual(p, msg));
		save(dir, me, en[i].name, c);
		CFDataRef o = loadfile(dir, other, en[i].name);
		if (o) {
			p = SecKeyCreateDecryptedData(priv[en[i].key], en[i].alg, o, &e);
			printf("%s: the other's decrypts %d\n", en[i].name, p && CFEqual(p, msg));
		}
	}
	printf("== key exchange\n");
	SecKeyRef peer = make(unhex(strchr(line[2], ' ') + 1), kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClassPrivate, &e);
	CFDictionaryRef none = CFDictionaryCreate(NULL, NULL, NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	e = NULL;
	CFDataRef z = SecKeyCopyKeyExchangeResult(priv[1], kSecKeyAlgorithmECDHKeyExchangeStandard, SecKeyCopyPublicKey(peer), none, &e);
	if (z) hex("ecdh", z); else err("ecdh", e);
	printf("== new keys\n");
	for (int i = 0; i < 2; i++) {
		e = NULL;
		SecKeyRef k = gen(kt[i].type, i ? 384 : 2048, &e);
		if (!k) { err("new", e); continue; }
		SecKeyAlgorithm a = i ? kSecKeyAlgorithmECDSASignatureMessageX962SHA256 : kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256;
		CFDataRef sig = SecKeyCreateSignature(k, a, msg, &e);
		printf("%s: block %zu, signs and verifies %d\n", kt[i].name, SecKeyGetBlockSize(k), sig && SecKeyVerifySignature(SecKeyCopyPublicKey(k), a, msg, sig, &e));
	}
	return 0;
}

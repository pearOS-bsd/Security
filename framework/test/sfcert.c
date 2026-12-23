/* The same program against the Mac's Security.framework and against ours: every line must be the same.  sfcert CERT.der...
 * The first line names the library that the calls really went to. */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecCertificate.h>
#include <Security/SecCertificatePriv.h>
#include <Security/SecPolicy.h>
#include <Security/SecItem.h>
#include <Security/SecTrust.h>
#include <Security/SecAccessControl.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void str(const char *k, CFTypeRef v) {
	char b[2048] = "(null)";
	if (v) {
		CFStringRef s = CFGetTypeID(v) == CFStringGetTypeID() ? CFRetain(v) : CFCopyDescription(v);
		if (!CFStringGetCString(s, b, sizeof(b), kCFStringEncodingUTF8)) b[0] = 0;
		CFRelease(s);
	}
	printf("%s: %s\n", k, b);
}
static void data(const char *k, CFDataRef d) {
	printf("%s:", k);
	if (!d) printf(" (null)");
	else for (CFIndex i = 0; i < CFDataGetLength(d); i++) printf(" %02x", CFDataGetBytePtr(d)[i]);
	printf("\n");
}
static SecCertificateRef load(const char *path) {
	static unsigned char b[65536];
	FILE *f = fopen(path, "rb");
	if (!f) exit(2);
	size_t n = fread(b, 1, sizeof(b), f);
	fclose(f);
	CFDataRef d = CFDataCreate(NULL, b, n);
	SecCertificateRef c = SecCertificateCreateWithData(NULL, d);
	CFRelease(d);
	return c;
}
/* sfcert -t anchor.der hostname leaf.der [intermediate.der...]: the client side of trust evaluation (the work is trustd's) */
static int trust(int argc, char **argv) {
	CFMutableArrayRef chain = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
	for (int i = 4; i < argc; i++) CFArrayAppendValue(chain, load(argv[i]));
	const void *anchor[] = { load(argv[2]) };
	CFArrayRef anchors = CFArrayCreate(NULL, anchor, 1, &kCFTypeArrayCallBacks);
	CFStringRef host = CFStringCreateWithCString(NULL, argv[3], kCFStringEncodingUTF8);
	SecTrustRef t = NULL;
	printf("create: %d\n", (int)SecTrustCreateWithCertificates(chain, SecPolicyCreateSSL(true, host), &t));
	printf("anchors: %d\n", (int)SecTrustSetAnchorCertificates(t, anchors));
	CFErrorRef e = NULL;
	bool ok = SecTrustEvaluateWithError(t, &e);
	printf("trusted: %d, error: %ld, chain: %ld\n", ok, e ? (long)CFErrorGetCode(e) : 0L, (long)SecTrustGetCertificateCount(t));
	SecTrustResultType r = 0;
	SecTrustGetTrustResult(t, &r);
	printf("result: %d\n", (int)r);
	return 0;
}
int main(int argc, char **argv) {
	Dl_info di;
	fprintf(stderr, "Security from %s\n", dladdr((void *)SecCertificateCreateWithData, &di) ? di.dli_fname : "?");
	if (argc > 4 && !strcmp(argv[1], "-t")) return trust(argc, argv);
	for (int i = 1; i < argc; i++) {
		static unsigned char buf[65536];
		FILE *f = fopen(argv[i], "rb");
		if (!f) return 1;
		size_t n = fread(buf, 1, sizeof(buf), f);
		fclose(f);
		printf("== %d\n", i);
		CFDataRef d = CFDataCreate(NULL, buf, n);
		SecCertificateRef c = SecCertificateCreateWithData(NULL, d);
		if (!c) { printf("not a certificate\n"); CFRelease(d); continue; }
		str("summary", SecCertificateCopySubjectSummary(c));
		CFStringRef cn = NULL;
		printf("common name status: %d\n", (int)SecCertificateCopyCommonName(c, &cn));
		str("common name", cn);
		CFArrayRef mails = NULL;
		SecCertificateCopyEmailAddresses(c, &mails);
		printf("emails: %ld\n", mails ? (long)CFArrayGetCount(mails) : -1L);
		data("serial", SecCertificateCopySerialNumberData(c, NULL));
		data("issuer", SecCertificateCopyNormalizedIssuerSequence(c));
		data("subject", SecCertificateCopyNormalizedSubjectSequence(c));
		data("spki sha256", SecCertificateCopySubjectPublicKeyInfoSHA256Digest(c));
		data("sha256", SecCertificateCopySHA256Digest(c));
		data("subject key id", SecCertificateGetSubjectKeyID(c) ? CFRetain(SecCertificateGetSubjectKeyID(c)) : NULL);
		CFDataRef back = SecCertificateCopyData(c);
		printf("data round trip: %d\n", back && CFEqual(back, d));
		SecCertificateRef c2 = SecCertificateCreateWithData(NULL, d);
		printf("equal: %d, type id ok: %d\n", CFEqual(c, c2), CFGetTypeID(c) == SecCertificateGetTypeID());
		CFRelease(c2); CFRelease(c); CFRelease(d);
	}
	printf("== bad input\n");
	CFDataRef junk = CFDataCreate(NULL, (const UInt8 *)"not a certificate", 17);
	printf("junk: %s\n", SecCertificateCreateWithData(NULL, junk) ? "certificate" : "(null)");
	CFErrorRef err = NULL;
	SecAccessControlRef ac = SecAccessControlCreateWithFlags(NULL, kSecAttrAccessibleWhenUnlocked, kSecAccessControlUserPresence, &err);
	printf("== access control\ncreated: %d, type id ok: %d\n", ac != NULL, ac && CFGetTypeID(ac) == SecAccessControlGetTypeID());
	return 0;
}

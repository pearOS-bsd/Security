/* trusteval [-h host] [-u uid] [-a anchor.der] leaf.der [intermediate.der ...]: SecTrustEvaluateWithError through the system's Security.framework (trustd). */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static SecCertificateRef load(const char *path) {
	FILE *f = fopen(path, "rb");
	if (!f) { perror(path); return NULL; }
	static UInt8 buf[65536];
	size_t n = fread(buf, 1, sizeof buf, f);
	fclose(f);
	CFDataRef d = CFDataCreate(NULL, buf, (CFIndex)n);
	SecCertificateRef c = SecCertificateCreateWithData(NULL, d);
	CFRelease(d);
	if (!c) fprintf(stderr, "%s: not a DER certificate\n", path);
	return c;
}

int main(int argc, char **argv) {
	const char *host = NULL, *anchor = NULL;
	CFMutableArrayRef certs = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "-h") && i + 1 < argc) host = argv[++i];
		else if (!strcmp(argv[i], "-u") && i + 1 < argc) { if (setuid((uid_t)atoi(argv[++i]))) { perror("setuid"); return 2; } }
		else if (!strcmp(argv[i], "-a") && i + 1 < argc) anchor = argv[++i];
		else {
			SecCertificateRef c = load(argv[i]);
			if (!c) return 2;
			CFArrayAppendValue(certs, c);
		}
	}
	CFStringRef h = host ? CFStringCreateWithCString(NULL, host, kCFStringEncodingUTF8) : NULL;
	SecPolicyRef pol = h ? SecPolicyCreateSSL(true, h) : SecPolicyCreateBasicX509();
	SecTrustRef trust = NULL;
	OSStatus st = SecTrustCreateWithCertificates(certs, pol, &trust);
	printf("SecTrustCreateWithCertificates: %d\n", (int)st);
	if (st) return 2;
	SecTrustSetNetworkFetchAllowed(trust, false);
	if (anchor) {
		SecCertificateRef a = load(anchor);
		if (!a) return 2;
		CFArrayRef as = CFArrayCreate(NULL, (const void **)&a, 1, &kCFTypeArrayCallBacks);
		SecTrustSetAnchorCertificates(trust, as);
	}
	CFErrorRef err = NULL;
	bool ok = SecTrustEvaluateWithError(trust, &err);
	SecTrustResultType res = 0;
	SecTrustGetTrustResult(trust, &res);
	printf("evaluate: %s, result %u, chain %ld\n", ok ? "TRUSTED" : "not trusted", (unsigned)res, (long)SecTrustGetCertificateCount(trust));
	if (err) {
		CFStringRef s = CFErrorCopyDescription(err);
		char b[1024];
		CFStringGetCString(s, b, sizeof b, kCFStringEncodingUTF8);
		printf("error %ld: %s\n", (long)CFErrorGetCode(err), b);
	}
	return ok ? 0 : 1;
}

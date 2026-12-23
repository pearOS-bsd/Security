/* trusteval [-h host] [-u uid] [-a anchor.der] [-r] [-f] [-R = -r -f] leaf.der [intermediate.der ...]: SecTrustEvaluateWithError through the system's Security.framework (trustd). */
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

/* "@file" as an argument: the words of that file (a test launchd passes only a few arguments) */
static char **expand(int *argc, char **argv) {
	char **out = calloc(64, sizeof *out);
	int n = 0;
	for (int i = 0; i < *argc && n < 60; i++) {
		if (argv[i][0] != '@') { out[n++] = argv[i]; continue; }
		FILE *f = fopen(argv[i] + 1, "r");
		if (!f) { perror(argv[i] + 1); exit(2); }
		char *buf = calloc(1, 4096);
		size_t len = fread(buf, 1, 4095, f);
		fclose(f);
		buf[len] = 0;
		for (char *w = strtok(buf, " \t\n"); w && n < 60; w = strtok(NULL, " \t\n")) out[n++] = w;
	}
	*argc = n;
	return out;
}

int main(int argc, char **argv) {
	argv = expand(&argc, argv);
	const char *host = NULL, *anchor = NULL;
	int revocation = 0, fetch = 0, verbose = 0;	/* -r: add a revocation policy (OCSP, a positive answer is required); -f: the network may be used */
	CFMutableArrayRef certs = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "-h") && i + 1 < argc) host = argv[++i];
		else if (!strcmp(argv[i], "-u") && i + 1 < argc) { if (setuid((uid_t)atoi(argv[++i]))) { perror("setuid"); return 2; } }
		else if (!strcmp(argv[i], "agent")) continue;	/* a test launchd puts a program whose last word is "agent" in the Aqua session: asks com.apple.trustd.agent */
		else if (!strncmp(argv[i], "-w", 2) && argv[i][2]) sleep((unsigned)atoi(argv[i] + 2));	/* -wN: wait N seconds (the daemon is still starting) */
		else if (!strcmp(argv[i], "-r")) revocation = 1;
		else if (!strcmp(argv[i], "-v")) verbose = 1;	/* print what SecTrustCopyResult says: EV, CT, revocation checked */
		else if (!strcmp(argv[i], "-f")) fetch = 1;
		else if (!strncmp(argv[i], "-R", 2)) { revocation = fetch = 1; if (argv[i][2]) sleep((unsigned)atoi(argv[i] + 2)); }	/* -R[N]: -r -f, and wait N seconds first (the daemon of a test launchd is still starting); one argument because the test launcher passes at most 6 */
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
	CFTypeRef pols = pol;
	if (revocation) {
		SecPolicyRef rev = SecPolicyCreateRevocation(kSecRevocationOCSPMethod | kSecRevocationRequirePositiveResponse);
		if (!rev) { fprintf(stderr, "SecPolicyCreateRevocation failed\n"); return 2; }
		const void *pv[2] = { pol, rev };
		pols = CFArrayCreate(NULL, pv, 2, &kCFTypeArrayCallBacks);
	}
	OSStatus st = SecTrustCreateWithCertificates(certs, pols, &trust);
	printf("SecTrustCreateWithCertificates: %d\n", (int)st);
	if (st) for (int i = 0; i < argc; i++) fprintf(stderr, "certs argv[%d]=%s\n", i, argv[i]);
	if (st) fprintf(stderr, "certs %ld policies type %lu (array %lu, policy %lu) count %ld\n", (long)CFArrayGetCount(certs), (unsigned long)CFGetTypeID(pols), (unsigned long)CFArrayGetTypeID(), (unsigned long)SecPolicyGetTypeID(), CFGetTypeID(pols) == CFArrayGetTypeID() ? (long)CFArrayGetCount(pols) : -1L);
	if (st) return 2;
	SecTrustSetNetworkFetchAllowed(trust, fetch ? true : false);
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
	if (verbose) {
		CFDictionaryRef r = SecTrustCopyResult(trust);
		const struct { const char *name; CFStringRef key; } keys[] = {
			{ "ExtendedValidation", kSecTrustExtendedValidation }, { "CertificateTransparency", kSecTrustCertificateTransparency },
			{ "CertificateTransparencyWhiteList", kSecTrustCertificateTransparencyWhiteList }, { "RevocationChecked", kSecTrustRevocationChecked },
			{ "OrganizationName", kSecTrustOrganizationName } };
		for (unsigned k = 0; r && k < sizeof keys / sizeof *keys; k++) {
			CFTypeRef v = CFDictionaryGetValue(r, keys[k].key);
			char b[256] = "(none)";
			if (v && CFGetTypeID(v) == CFBooleanGetTypeID()) snprintf(b, sizeof b, "%s", CFBooleanGetValue(v) ? "true" : "false");
			else if (v && CFGetTypeID(v) == CFStringGetTypeID()) CFStringGetCString(v, b, sizeof b, kCFStringEncodingUTF8);
			else if (v && CFGetTypeID(v) == CFDateGetTypeID()) snprintf(b, sizeof b, "(date)");
			printf("result %s: %s\n", keys[k].name, b);
		}
	}
	return ok ? 0 : 1;
}

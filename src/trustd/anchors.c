/*
 * The anchor cache of trustd (Apple: SecAnchorCache.m, Objective-C over the OTA trust store).
 *
 * What macOS 26.7.2 has (observed on the Mac VM, see docs TRUSTD-SECD.md section 12):
 *   /System/Library/Security/Certificates.bundle/Contents/Resources/Anchors/<SHA-256 of the DER>.cer   one file per anchor (290 on the Mac)
 *   .../Resources/Anchors.plist   the anchor table: key = hex SHA-1 of the normalized subject, value = array of records
 *                                 { type: system | custom | platform | test-system | test-custom | test-platform,
 *                                   oids: [policy OIDs the anchor is limited to, empty = not limited], sha2: SHA-256 of the cert, spki-sha2: of its key }
 * The 158 certificates of Apple's open security_certificates are exactly the Mac's "system" ones; the other 132 are "custom" (limited to Apple
 * policies, 119) or "test-*" (13, ignored on a production system).  So a folder alone cannot say which anchor is good for what.
 *
 * Here: the same table.  With Anchors.plist (taken from the owner's Mac by macdeps onto the cache disk) the records are Apple's and are used as
 * Apple's SecAnchorCache.m uses them (type and policy filter of anchorRecordsPermitttedForPolicy, test types refused).  Without it (the open
 * 158 roots only) each certificate gets one record {type: system, oids: []}, as before.  The hard-coded Apple roots (SecCopyBuiltInAppleTrustAnchors) are added as
 * Apple does (platform + system record, overriding the table).  Not done: the PKITrustStore over-the-air asset (AutoAsset; older than the bundle on the Mac).
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecCertificatePriv.h>
#include <Security/SecCertificateInternal.h>
#include <Security/SecPolicyPriv.h>
#include <CommonCrypto/CommonDigest.h>
#include <utilities/SecAppleAnchorPriv.h>
#include "trust/trustd/SecAnchorCache.h"
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define ANCHORS "/System/Library/Security/Certificates.bundle/Contents/Resources/Anchors"

CFStringRef kSecAnchorTypeUnspecified = CFSTR("unspecified");
CFStringRef kSecAnchorTypeSystem = CFSTR("system");
CFStringRef kSecAnchorTypePlatform = CFSTR("platform");
CFStringRef kSecAnchorTypeCustom = CFSTR("custom");
CFStringRef kSecAnchorTypeSystemTEST = CFSTR("test-system");
CFStringRef kSecAnchorTypePlatformTEST = CFSTR("test-platform");
CFStringRef kSecAnchorTypeCustomTEST = CFSTR("test-custom");

/* .../Certificates.bundle/Contents/Resources: where Apple's OTAPKI reads Anchors.plist, ValidUpdate.plist and valid.sqlite3 (SecSystemTrustStoreCopyResourceURL) */
const char *pearos_trust_resources(void) {
	static char res[1024];
	const char *dir = getenv("PEAROS_ANCHORS") ? getenv("PEAROS_ANCHORS") : ANCHORS;
	snprintf(res, sizeof res, "%s", dir);
	char *slash = strrchr(res, '/');
	if (slash) *slash = 0;
	return res;
}

static CFMutableDictionaryRef certs;	/* hex SHA-256 -> SecCertificateRef (the Anchors folder) */
static CFDictionaryRef table;		/* lookup key -> CFArray of records */
static CFMutableSetRef appleLookups;	/* keys with a platform record */
static dispatch_once_t once;

/* Apple: SecAnchorCache +allowTestAnchors is false */
static bool allowTestAnchors(void) { return false; }

static CFStringRef hexString(const unsigned char *b, unsigned n) {
	char hex[2 * 64 + 1];
	for (unsigned i = 0; i < n && i < 64; i++) snprintf(hex + 2 * i, 3, "%02X", b[i]);
	return CFStringCreateWithCString(NULL, hex, kCFStringEncodingASCII);
}

static CFStringRef digestHex(CFDataRef d) { return d ? hexString(CFDataGetBytePtr(d), (unsigned)CFDataGetLength(d)) : NULL; }

static CFStringRef certHash(SecCertificateRef c) {
	unsigned char md[CC_SHA256_DIGEST_LENGTH];
	CC_SHA256(SecCertificateGetBytePtr(c), (CC_LONG)SecCertificateGetLength(c), md);
	return hexString(md, sizeof md);
}

/* the lookup key: hex SHA-1 of the normalized subject (what SecCertificateSource asks with the child's normalized issuer) */
static CFStringRef subjectKey(SecCertificateRef c) {
	CFDataRef s = SecCertificateGetNormalizedSubjectContent(c);
	if (!s) return NULL;
	unsigned char md[CC_SHA1_DIGEST_LENGTH];
	CC_SHA1(CFDataGetBytePtr(s), (CC_LONG)CFDataGetLength(s), md);
	return hexString(md, sizeof md);
}

static CFStringRef spkiHash(SecCertificateRef c) {
	CFDataRef d = SecCertificateCopySubjectPublicKeyInfoSHA256Digest(c);
	CFStringRef s = digestHex(d);
	if (d) CFRelease(d);
	return s;
}

static CFDictionaryRef loadPlist(const char *dir) {
	char path[1100];
	const char *env = getenv("PEAROS_ANCHORS_PLIST");
	if (env) snprintf(path, sizeof path, "%s", env);
	else {
		/* .../Resources/Anchors -> .../Resources/Anchors.plist */
		snprintf(path, sizeof path, "%s.plist", dir);
	}
	int fd = open(path, O_RDONLY);
	if (fd < 0) return NULL;
	CFMutableDataRef data = CFDataCreateMutable(NULL, 0);
	unsigned char buf[65536];
	ssize_t n;
	while ((n = read(fd, buf, sizeof buf)) > 0) CFDataAppendBytes(data, buf, n);
	close(fd);
	CFPropertyListRef p = CFPropertyListCreateWithData(NULL, data, kCFPropertyListImmutable, NULL, NULL);
	CFRelease(data);
	if (p && CFGetTypeID(p) != CFDictionaryGetTypeID()) {
		fprintf(stderr, "trustd: %s is not a dictionary\n", path);
		CFRelease(p);
		p = NULL;
	}
	return (CFDictionaryRef)p;
}

static void load(void) {
	certs = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	appleLookups = CFSetCreateMutable(NULL, 0, &kCFTypeSetCallBacks);
	const char *dir = getenv("PEAROS_ANCHORS") ? getenv("PEAROS_ANCHORS") : ANCHORS;
	DIR *d = opendir(dir);
	if (!d) {
		fprintf(stderr, "trustd: no anchors: cannot open %s\n", dir);
		table = CFDictionaryCreate(NULL, NULL, NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
		return;
	}
	struct dirent *e;
	static UInt8 buf[16384];
	while ((e = readdir(d))) {
		char path[1024];
		if (e->d_name[0] == '.') continue;
		snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
		int fd = open(path, O_RDONLY);
		if (fd < 0) continue;
		ssize_t n = read(fd, buf, sizeof buf);
		close(fd);
		if (n <= 0) continue;
		CFDataRef data = CFDataCreate(NULL, buf, n);
		SecCertificateRef c = SecCertificateCreateWithData(NULL, data);
		CFRelease(data);
		if (c) {
			CFStringRef h = certHash(c);
			CFDictionarySetValue(certs, h, c);
			CFRelease(h);
			CFRelease(c);
		}
	}
	closedir(d);

	CFDictionaryRef plist = loadPlist(dir);
	if (plist) {
		table = plist;
	} else {
		/* the open roots only: one unconstrained system record for each certificate */
		CFMutableDictionaryRef t = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
		CFIndex n = CFDictionaryGetCount(certs);
		const void **vals = malloc(n * sizeof *vals);
		CFDictionaryGetKeysAndValues(certs, NULL, vals);
		for (CFIndex i = 0; i < n; i++) {
			SecCertificateRef c = (SecCertificateRef)vals[i];
			CFStringRef key = subjectKey(c), sha2 = certHash(c), spki = spkiHash(c);
			if (!key || !sha2 || !spki) { if (key) CFRelease(key); if (sha2) CFRelease(sha2); if (spki) CFRelease(spki); continue; }
			const void *ks[4] = { CFSTR("type"), CFSTR("oids"), CFSTR("sha2"), CFSTR("spki-sha2") };
			CFArrayRef oids = CFArrayCreate(NULL, NULL, 0, &kCFTypeArrayCallBacks);
			const void *vs[4] = { kSecAnchorTypeSystem, oids, sha2, spki };
			CFDictionaryRef rec = CFDictionaryCreate(NULL, ks, vs, 4, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
			CFMutableArrayRef list = (CFMutableArrayRef)CFDictionaryGetValue(t, key);
			if (!list) {
				list = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
				CFDictionarySetValue(t, key, list);
				CFRelease(list);
			}
			CFArrayAppendValue(list, rec);
			CFRelease(rec); CFRelease(oids); CFRelease(key); CFRelease(sha2); CFRelease(spki);
		}
		free(vals);
		table = t;
	}

	/* Apple: -loadAppleAnchors adds the hard-coded Apple roots (-loadBuiltInAppleAnchors: SecCopyBuiltInAppleTrustAnchors, compiled in from OSX/utilities/SecAppleAnchor.c) and they
	 * override the table's entries for their keys: one platform and one system record each (test types for a non-production root) */
	{
		CFMutableDictionaryRef merged = CFDictionaryCreateMutableCopy(NULL, 0, table);
		CFDictionaryRef builtin = SecCopyBuiltInAppleTrustAnchors(allowTestAnchors());
		CFIndex nb = builtin ? CFDictionaryGetCount(builtin) : 0;
		const void **bk = malloc((nb + 1) * sizeof *bk), **bv = malloc((nb + 1) * sizeof *bv);
		if (builtin) CFDictionaryGetKeysAndValues(builtin, bk, bv);
		CFMutableDictionaryRef fresh = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
		for (CFIndex i = 0; i < nb; i++) {
			SecCertificateRef c = (SecCertificateRef)bk[i];
			bool prod = CFBooleanGetValue((CFBooleanRef)bv[i]);
			if (!prod && !allowTestAnchors()) continue;
			CFStringRef key = subjectKey(c), sha2 = certHash(c), spki = spkiHash(c);
			if (!key || !sha2 || !spki) { if (key) CFRelease(key); if (sha2) CFRelease(sha2); if (spki) CFRelease(spki); continue; }
			CFDictionarySetValue(certs, sha2, c);
			CFMutableArrayRef list = (CFMutableArrayRef)CFDictionaryGetValue(fresh, key);
			if (!list) { list = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks); CFDictionarySetValue(fresh, key, list); CFRelease(list); }
			CFArrayRef oids = CFArrayCreate(NULL, NULL, 0, &kCFTypeArrayCallBacks);
			CFStringRef types[2] = { prod ? kSecAnchorTypePlatform : kSecAnchorTypePlatformTEST, prod ? kSecAnchorTypeSystem : kSecAnchorTypeSystemTEST };
			for (int t = 0; t < 2; t++) {
				const void *ks[4] = { CFSTR("type"), CFSTR("oids"), CFSTR("sha2"), CFSTR("spki-sha2") };
				const void *vs[4] = { types[t], oids, sha2, spki };
				CFDictionaryRef rec = CFDictionaryCreate(NULL, ks, vs, 4, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
				CFArrayAppendValue(list, rec);
				CFRelease(rec);
			}
			CFRelease(oids); CFRelease(key); CFRelease(sha2); CFRelease(spki);
		}
		CFIndex nf = CFDictionaryGetCount(fresh);
		const void **fk = malloc((nf + 1) * sizeof *fk), **fv = malloc((nf + 1) * sizeof *fv);
		CFDictionaryGetKeysAndValues(fresh, fk, fv);
		for (CFIndex i = 0; i < nf; i++) CFDictionarySetValue(merged, fk[i], fv[i]);	/* built-in anchors override the table */
		free(fk); free(fv); free(bk); free(bv);
		CFRelease(fresh);
		if (builtin) CFRelease(builtin);
		CFRelease(table);
		table = merged;
	}

	/* keys that have a platform record are the Apple anchors' keys (Apple: -loadAppleAnchors) */
	CFIndex nk = CFDictionaryGetCount(table);
	const void **keys = malloc((nk + 1) * sizeof *keys), **vals = malloc((nk + 1) * sizeof *vals);
	CFDictionaryGetKeysAndValues(table, keys, vals);
	for (CFIndex i = 0; i < nk; i++) {
		if (CFGetTypeID(vals[i]) != CFArrayGetTypeID()) continue;
		for (CFIndex j = 0, m = CFArrayGetCount(vals[i]); j < m; j++) {
			CFDictionaryRef r = CFArrayGetValueAtIndex(vals[i], j);
			if (CFGetTypeID(r) != CFDictionaryGetTypeID()) continue;
			CFStringRef type = CFDictionaryGetValue(r, CFSTR("type"));
			if (type && CFGetTypeID(type) == CFStringGetTypeID() &&
			    (CFEqual(type, kSecAnchorTypePlatform) || (allowTestAnchors() && CFEqual(type, kSecAnchorTypePlatformTEST))))
				CFSetAddValue(appleLookups, keys[i]);
		}
	}
	free(keys); free(vals);
	fprintf(stderr, "trustd: %ld anchor files, %ld lookup keys%s\n", (long)CFDictionaryGetCount(certs), (long)CFDictionaryGetCount(table), plist ? " (Anchors.plist)" : " (no Anchors.plist: every file is a system anchor)");
}

void SecAnchorCacheInitialize(void) { dispatch_once(&once, ^{ load(); }); }

static CFArrayRef recordsForKey(CFStringRef key) {
	CFArrayRef r = key ? CFDictionaryGetValue(table, key) : NULL;
	return (r && CFGetTypeID(r) == CFArrayGetTypeID()) ? r : NULL;
}

/* Apple: -anchorRecordsForLookupKey:hash:hashKey: */
static CFArrayRef recordsMatching(SecCertificateRef cert, CFStringRef (*hash)(SecCertificateRef), CFStringRef hashKey) {
	SecAnchorCacheInitialize();
	CFStringRef key = subjectKey(cert), h = hash(cert);
	CFMutableArrayRef out = NULL;
	CFArrayRef recs = recordsForKey(key);
	for (CFIndex i = 0, n = recs ? CFArrayGetCount(recs) : 0; h && i < n; i++) {
		CFDictionaryRef r = CFArrayGetValueAtIndex(recs, i);
		if (CFGetTypeID(r) != CFDictionaryGetTypeID()) continue;
		CFStringRef v = CFDictionaryGetValue(r, hashKey);
		if (v && CFGetTypeID(v) == CFStringGetTypeID() && CFStringCompare(v, h, kCFCompareCaseInsensitive) == kCFCompareEqualTo) {
			if (!out) out = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
			CFArrayAppendValue(out, r);
		}
	}
	if (key) CFRelease(key);
	if (h) CFRelease(h);
	return out;
}

CFArrayRef SecAnchorCacheCopyAnchorRecordsForCertificate(SecCertificateRef certificate) { return recordsMatching(certificate, certHash, CFSTR("sha2")); }

/* by key: the same subject public key (a cross-signed certificate of an anchor) */
CFArrayRef SecAnchorCacheCopyAnchorRecordsForSPKI(SecCertificateRef certificate) { return recordsMatching(certificate, spkiHash, CFSTR("spki-sha2")); }

/* Apple: -anchorsForKey: every certificate of the records of the key (the type filter is applied later, by the policy) */
CFArrayRef SecAnchorCacheCopyParentCertificates(CFStringRef key) {
	SecAnchorCacheInitialize();
	CFMutableArrayRef out = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
	CFArrayRef recs = recordsForKey(key);
	if (!recs) {
		/* the plist has upper-case keys, lookups may come in any case */
		CFStringRef up = CFStringCreateMutableCopy(NULL, 0, key);
		CFStringUppercase((CFMutableStringRef)up, NULL);
		recs = recordsForKey(up);
		CFRelease(up);
	}
	for (CFIndex i = 0, n = recs ? CFArrayGetCount(recs) : 0; i < n; i++) {
		CFDictionaryRef r = CFArrayGetValueAtIndex(recs, i);
		if (CFGetTypeID(r) != CFDictionaryGetTypeID()) continue;
		CFStringRef sha2 = CFDictionaryGetValue(r, CFSTR("sha2"));
		SecCertificateRef c = NULL;
		if (sha2 && CFGetTypeID(sha2) == CFStringGetTypeID()) {
			CFStringRef up = CFStringCreateMutableCopy(NULL, 0, sha2);
			CFStringUppercase((CFMutableStringRef)up, NULL);
			c = (SecCertificateRef)CFDictionaryGetValue(certs, up);
			CFRelease(up);
		}
		if (c && !CFArrayContainsValue(out, CFRangeMake(0, CFArrayGetCount(out)), c)) CFArrayAppendValue(out, c);
	}
	return out;
}

/* Apple: +anchorRecordsPermitttedForPolicy:policyId: */
CFArrayRef SecAnchorPolicyPermittedAnchorRecords(CFArrayRef anchorRecords, CFStringRef policyId) {
	if (!anchorRecords || CFGetTypeID(anchorRecords) != CFArrayGetTypeID()) return NULL;
	bool systemAnchorsAllowed = !SecPolicyUsesConstrainedAnchors(policyId);
	bool appleAnchors = SecPolicyUsesAppleAnchors(policyId);
	bool customAnchors = !systemAnchorsAllowed && !appleAnchors;
	bool test = allowTestAnchors();
	CFMutableArrayRef out = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
	for (CFIndex i = 0, n = CFArrayGetCount(anchorRecords); i < n; i++) {
		CFDictionaryRef r = CFArrayGetValueAtIndex(anchorRecords, i);
		if (CFGetTypeID(r) != CFDictionaryGetTypeID()) continue;
		CFArrayRef oids = CFDictionaryGetValue(r, CFSTR("oids"));
		CFStringRef type = CFDictionaryGetValue(r, CFSTR("type"));
		if (!oids || CFGetTypeID(oids) != CFArrayGetTypeID() || !type || CFGetTypeID(type) != CFStringGetTypeID()) continue;
		bool constrainedToPolicy = oids && policyId && CFArrayContainsValue(oids, CFRangeMake(0, CFArrayGetCount(oids)), policyId);
		bool isSystem = CFEqual(type, kSecAnchorTypeSystem) || (test && CFEqual(type, kSecAnchorTypeSystemTEST));
		bool isCustom = CFEqual(type, kSecAnchorTypeCustom) || (test && CFEqual(type, kSecAnchorTypeCustomTEST));
		bool isPlatform = CFEqual(type, kSecAnchorTypePlatform) || (test && CFEqual(type, kSecAnchorTypePlatformTEST));
		if (systemAnchorsAllowed && isSystem) {
			if (CFArrayGetCount(oids) < 1 || constrainedToPolicy) CFArrayAppendValue(out, r);
		} else if (customAnchors && isCustom) {
			if (constrainedToPolicy) CFArrayAppendValue(out, r);
		} else if (appleAnchors && isPlatform) {
			if (CFArrayGetCount(oids) < 1 || constrainedToPolicy) CFArrayAppendValue(out, r);
		}
	}
	if (CFArrayGetCount(out) == 0) { CFRelease(out); return NULL; }
	return out;
}

/* Apple: -anchorsForPolicyId: the certificates of every record the policy permits */
CFArrayRef SecAnchorCacheCopyAnchors(CFStringRef policyId) {
	SecAnchorCacheInitialize();
	CFMutableArrayRef out = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
	CFIndex nk = CFDictionaryGetCount(table);
	const void **vals = malloc((nk + 1) * sizeof *vals);
	CFDictionaryGetKeysAndValues(table, NULL, vals);
	for (CFIndex i = 0; i < nk; i++) {
		CFArrayRef ok = SecAnchorPolicyPermittedAnchorRecords(vals[i], policyId);
		for (CFIndex j = 0, m = ok ? CFArrayGetCount(ok) : 0; j < m; j++) {
			CFStringRef sha2 = CFDictionaryGetValue(CFArrayGetValueAtIndex(ok, j), CFSTR("sha2"));
			if (!sha2 || CFGetTypeID(sha2) != CFStringGetTypeID()) continue;
			CFStringRef up = CFStringCreateMutableCopy(NULL, 0, sha2);
			CFStringUppercase((CFMutableStringRef)up, NULL);
			SecCertificateRef c = (SecCertificateRef)CFDictionaryGetValue(certs, up);
			CFRelease(up);
			if (c && !CFArrayContainsValue(out, CFRangeMake(0, CFArrayGetCount(out)), c)) CFArrayAppendValue(out, c);
		}
		if (ok) CFRelease(ok);
	}
	free(vals);
	if (CFArrayGetCount(out) == 0) { CFRelease(out); return NULL; }
	return out;
}

/* Apple: SecAnchorCacheIsBuiltInAppleAnchor: the hard-coded Apple roots (SecIsBuiltInAppleAnchor, OSX/utilities/SecAppleAnchor.c) */
bool SecAnchorCacheIsBuiltInAppleAnchor(SecCertificateRef certificate) { return SecIsBuiltInAppleAnchor(certificate, 0); }

bool SecAnchorCacheIsAppleAnchor(SecCertificateRef certificate) {
	SecAnchorCacheInitialize();
	CFStringRef key = subjectKey(certificate);
	bool r = false;
	if (key && CFSetContainsValue(appleLookups, key)) {
		CFArrayRef recs = SecAnchorCacheCopyAnchorRecordsForCertificate(certificate);	/* the anchor itself, not only its key */
		r = recs && CFArrayGetCount(recs) > 0;
		if (recs) CFRelease(recs);
	}
	if (key) CFRelease(key);
	return r;
}

/* Apple: { certificate data -> BOOL production } for the Apple (platform) anchors the policy permits (the test anchors are not allowed here) */
CFDictionaryRef SecAnchorCacheCopyAppleAnchors(CFStringRef policyId) {
	SecAnchorCacheInitialize();
	CFMutableDictionaryRef out = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFIndex n = CFSetGetCount(appleLookups);
	const void **keys = malloc((n + 1) * sizeof *keys);
	CFSetGetValues(appleLookups, keys);
	for (CFIndex i = 0; i < n; i++) {
		CFArrayRef recs = recordsForKey(keys[i]);
		CFArrayRef ok = policyId ? SecAnchorPolicyPermittedAnchorRecords(recs, policyId) : (recs ? CFArrayCreateCopy(NULL, recs) : NULL);
		if (!ok) continue;
		CFArrayRef certsOfKey = SecAnchorCacheCopyParentCertificates(keys[i]);
		for (CFIndex j = 0, m = CFArrayGetCount(certsOfKey); j < m; j++) {
			CFDataRef d = SecCertificateCopyData((SecCertificateRef)CFArrayGetValueAtIndex(certsOfKey, j));
			if (d) { CFDictionarySetValue(out, d, kCFBooleanTrue); CFRelease(d); }
		}
		CFRelease(certsOfKey); CFRelease(ok);
	}
	free(keys);
	return out;
}

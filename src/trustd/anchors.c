/*
 * The anchor cache of trustd (Apple: SecAnchorCache.m, Objective-C over the OTA trust store): here the system anchors are the DER certificates of
 * one directory, /System/Library/Security/Certificates.bundle/Contents/Resources/Anchors/<SHA-256>.cer, made at build time from Apple's
 * open-source security_certificates.  Each anchor record is {type: kSecAnchorTypeSystem} (no policy constraints).  Not done: constrained anchors,
 * EV mapping, platform (Apple) anchors, over-the-air updates.
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecCertificatePriv.h>
#include <Security/SecCertificateInternal.h>
#include <CommonCrypto/CommonDigest.h>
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

static CFMutableArrayRef anchors;	/* SecCertificateRef */
static dispatch_once_t once;

static void load(void) {
	anchors = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
	const char *dir = getenv("PEAROS_ANCHORS") ? getenv("PEAROS_ANCHORS") : ANCHORS;
	DIR *d = opendir(dir);
	if (!d) {
		fprintf(stderr, "trustd: no anchors: cannot open %s\n", dir);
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
			CFArrayAppendValue(anchors, c);
			CFRelease(c);
		}
	}
	closedir(d);
	fprintf(stderr, "trustd: %ld system anchors\n", (long)CFArrayGetCount(anchors));
}

void SecAnchorCacheInitialize(void) { dispatch_once(&once, ^{ load(); }); }

/* the lookup key: hex SHA-1 of the normalized subject (what SecCertificateSource asks with the child's normalized issuer) */
static CFStringRef subjectKey(SecCertificateRef c) {
	CFDataRef s = SecCertificateGetNormalizedSubjectContent(c);
	if (!s) return NULL;
	unsigned char md[CC_SHA1_DIGEST_LENGTH];
	CC_SHA1(CFDataGetBytePtr(s), (CC_LONG)CFDataGetLength(s), md);
	char hex[2 * sizeof md + 1];
	for (unsigned i = 0; i < sizeof md; i++) snprintf(hex + 2 * i, 3, "%02X", md[i]);
	return CFStringCreateWithCString(NULL, hex, kCFStringEncodingASCII);
}

CFArrayRef SecAnchorCacheCopyParentCertificates(CFStringRef key) {
	SecAnchorCacheInitialize();
	CFMutableArrayRef r = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
	for (CFIndex i = 0, n = CFArrayGetCount(anchors); i < n; i++) {
		SecCertificateRef c = (SecCertificateRef)CFArrayGetValueAtIndex(anchors, i);
		CFStringRef k = subjectKey(c);
		if (k && CFStringCompare(k, key, kCFCompareCaseInsensitive) == kCFCompareEqualTo) CFArrayAppendValue(r, c);
		if (k) CFRelease(k);
	}
	return r;
}

static CFArrayRef records(Boolean found) {
	if (!found) return NULL;
	const void *k = CFSTR("type"), *v = kSecAnchorTypeSystem;
	CFDictionaryRef d = CFDictionaryCreate(NULL, &k, &v, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFArrayRef a = CFArrayCreate(NULL, (const void **)&d, 1, &kCFTypeArrayCallBacks);
	CFRelease(d);
	return a;
}

CFArrayRef SecAnchorCacheCopyAnchorRecordsForCertificate(SecCertificateRef certificate) {
	SecAnchorCacheInitialize();
	return records(CFArrayContainsValue(anchors, CFRangeMake(0, CFArrayGetCount(anchors)), certificate));
}

/* by key: the same subject public key (a cross-signed certificate of an anchor) */
CFArrayRef SecAnchorCacheCopyAnchorRecordsForSPKI(SecCertificateRef certificate) {
	SecAnchorCacheInitialize();
	CFDataRef spki = SecCertificateCopySubjectPublicKeyInfoSHA256Digest(certificate);
	Boolean found = false;
	for (CFIndex i = 0, n = CFArrayGetCount(anchors); spki && !found && i < n; i++) {
		CFDataRef o = SecCertificateCopySubjectPublicKeyInfoSHA256Digest((SecCertificateRef)CFArrayGetValueAtIndex(anchors, i));
		if (o) {
			found = CFEqual(o, spki);
			CFRelease(o);
		}
	}
	if (spki) CFRelease(spki);
	return records(found);
}

CFArrayRef SecAnchorPolicyPermittedAnchorRecords(CFArrayRef r, CFStringRef policyId) {
	(void)policyId;
	return (r && CFArrayGetCount(r)) ? CFArrayCreateCopy(NULL, r) : NULL;
}

CFArrayRef SecAnchorCacheCopyAnchors(CFStringRef policyId) {
	(void)policyId;
	SecAnchorCacheInitialize();
	return CFArrayCreateCopy(NULL, anchors);
}

CFDictionaryRef SecAnchorCacheCopyAppleAnchors(CFStringRef policyId) {
	(void)policyId;
	return CFDictionaryCreate(NULL, NULL, NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
}

bool SecAnchorCacheIsBuiltInAppleAnchor(SecCertificateRef certificate) { (void)certificate; return false; }
bool SecAnchorCacheIsAppleAnchor(SecCertificateRef certificate) { (void)certificate; return false; }

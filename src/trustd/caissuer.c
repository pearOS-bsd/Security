/*
 * CA issuer fetches (AIA, RFC 5280 4.2.2.1) for trustd: SecCAIssuerRequest.m of Apple uses NSURLSession with a delegate; here a worker block and
 * src/trustd/http.c.  The same rules: the cache first (non-expired entries whose subject is the issuer of the certificate), at most 10 entries,
 * at most 3 requests, http only, the next URI when an answer holds no parent, the Cache-Control max-age (1 h .. 7 days, default 1 day) bounds the
 * cache time, at the end the expired cache entries are better than nothing, the answer is a DER certificate, a certs-only CMS message or a PEM.
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecCertificatePriv.h>
#include <Security/SecCertificateInternal.h>
#include <Security/SecCMS.h>
#include <dispatch/dispatch.h>
#include <stdlib.h>
#include <string.h>
#include "trust/trustd/SecCAIssuerRequest.h"
#include "trust/trustd/SecCAIssuerCache.h"
#include "trust/trustd/SecTrustServer.h"
#include "utilities/debugging.h"
#include "http.h"

#define MAX_CA_ISSUERS 3
#define CA_ISSUERS_REQUEST_THRESHOLD 10
#define MAX_AGE_DEFAULT (60.0 * 60.0 * 24.0)
#define MAX_AGE_MIN (60.0 * 60.0)
#define MAX_AGE_MAX (60.0 * 60.0 * 24.0 * 7)
#define FETCH_TIMEOUT 3.0

extern CFArrayRef SecCMSCertificatesOnlyMessageCopyCertificates(CFDataRef message) __attribute__((weak_import));

/* a DER certificate, a certs-only CMS message, or (a CA that does it wrong) a PEM certificate */
static CFArrayRef certificates_from_data(CFDataRef data) {
	SecCertificateRef c = SecCertificateCreateWithData(NULL, data);
	if (c) {
		CFArrayRef r = CFArrayCreate(NULL, (const void **)&c, 1, &kCFTypeArrayCallBacks);
		CFRelease(c);
		return r;
	}
	if (SecCMSCertificatesOnlyMessageCopyCertificates) {
		CFArrayRef r = SecCMSCertificatesOnlyMessageCopyCertificates(data);
		if (r) return r;
	}
	c = SecCertificateCreateWithPEM(NULL, data);
	if (c) {
		CFArrayRef r = CFArrayCreate(NULL, (const void **)&c, 1, &kCFTypeArrayCallBacks);
		CFRelease(c);
		return r;
	}
	return NULL;
}

/* consumes `putative`; the ones whose normalized subject is the normalized issuer of `cert` (all of them when there is no certificate) */
static CFArrayRef convert_to_parents(SecCertificateRef cert, CFArrayRef putative) {
	if (!putative || !cert) return putative;
	CFDataRef nic = SecCertificateGetNormalizedIssuerContent(cert);
	CFMutableArrayRef parents = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
	for (CFIndex i = 0; i < CFArrayGetCount(putative); i++) {
		SecCertificateRef p = (SecCertificateRef)CFArrayGetValueAtIndex(putative, i);
		CFDataRef pnc = SecCertificateGetNormalizedSubjectContent(p);
		if (nic && pnc && CFEqual(nic, pnc)) CFArrayAppendValue(parents, p);
	}
	CFRelease(putative);
	if (CFArrayGetCount(parents) == 0) { CFRelease(parents); return NULL; }
	return parents;
}

static bool is_http(CFURLRef u) {
	CFStringRef s = u ? CFURLCopyScheme(u) : NULL;
	bool r = s && CFEqual(s, CFSTR("http"));
	if (s) CFRelease(s);
	return r;
}

static CFArrayRef cache_copy_parents(SecCertificateRef cert, CFArrayRef issuers, bool expired) {
	for (CFIndex i = 0; i < CFArrayGetCount(issuers); i++) {
		CFURLRef u = CFArrayGetValueAtIndex(issuers, i);
		if (!is_http(u)) continue;
		CFArrayRef p = convert_to_parents(cert, SecCAIssuerCacheCopyMatching(u, expired));
		if (p) { secdebug("caissuer", "cache hit, for %@. no request issued", u); return p; }
	}
	return NULL;
}

bool SecCAIssuerCopyParents(SecCertificateRef certificate, void *context, void (*callback)(void *, CFArrayRef)) {
	CFArrayRef issuers = SecCertificateGetCAIssuers(certificate);
	if (!issuers) { callback(context, NULL); return true; }	/* no caissuer URLs: done */
	CFArrayRef parents = cache_copy_parents(certificate, issuers, false);
	if (parents) { callback(context, parents); CFRelease(parents); return true; }
	CFIndex count = CFArrayGetCount(issuers);
	if (count >= CA_ISSUERS_REQUEST_THRESHOLD) {
		secnotice("caissuer", "too many caIssuer entries (%ld)", (long)count);
		callback(context, NULL);
		return true;
	}
	/* the URIs we will try (http only, at most 3) */
	CFMutableArrayRef uris = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
	for (CFIndex i = 0; i < count && CFArrayGetCount(uris) < MAX_CA_ISSUERS; i++) {
		CFURLRef u = CFArrayGetValueAtIndex(issuers, i);
		if (is_http(u)) CFArrayAppendValue(uris, u); else secnotice("http", "skipping unsupported scheme");
	}
	if (CFArrayGetCount(uris) == 0) { CFRelease(uris); callback(context, NULL); return true; }
	SecPathBuilderRef builder = (SecPathBuilderRef)context;
	CFRetain(certificate); CFRetain(issuers);
	dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
		CFArrayRef found = NULL;
		for (CFIndex i = 0; i < CFArrayGetCount(uris) && !found; i++) {
			CFURLRef uri = CFArrayGetValueAtIndex(uris, i);
			char url[1024], host[128] = "";
			if (!CFStringGetCString(CFURLGetString(uri), url, sizeof url, kCFStringEncodingUTF8)) continue;
			CFStringRef h = CFURLCopyHostName(uri);
			if (h) { CFStringGetCString(h, host, sizeof host, kCFStringEncodingUTF8); CFRelease(h); }
			if (host[0] && pear_host_skipped(host)) { secnotice("http", "skipping host due to too many recent timeouts: %s", host); continue; }
			uint8_t *body = NULL; size_t blen = 0; double maxage = -1;
			int r = pear_http_fetch(url, NULL, 0, FETCH_TIMEOUT, &body, &blen, &maxage);
			if (r == -6) { secnotice("http", "skipping SSRF-denied destination for CAIssuerDelegate: %s", url); continue; }
			if (host[0]) pear_host_result(host, r == -2 || r == -4);
			if (r != 0) { secnotice("caissuer", "Failed to download issuer %s (%d)", url, r); continue; }
			CFDataRef d = CFDataCreate(NULL, body, (CFIndex)blen);
			free(body);
			CFArrayRef certs = d ? certificates_from_data(d) : NULL;
			if (d) CFRelease(d);
			if (!certs) { secdebug("caissuer", "no parents for %s", url); continue; }
			CFTimeInterval age = (maxage >= MAX_AGE_MIN && maxage <= MAX_AGE_MAX) ? maxage : MAX_AGE_DEFAULT;
			SecCAIssuerCacheAddCertificates(certs, uri, age + CFAbsoluteTimeGetCurrent());
			found = certs;	/* the whole answer, as Apple's: the builder takes the ones that fit */
		}
		if (!found) found = cache_copy_parents(NULL, uris, true);	/* whatever the cache has, even expired */
		dispatch_async(SecPathBuilderGetQueue(builder), ^{
			callback(builder, found);
			if (found) CFRelease(found);
		});
		CFRelease(uris); CFRelease(certificate); CFRelease(issuers);
	});
	return false;
}

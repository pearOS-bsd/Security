/*
 * OCSP over the network for trustd (SecRevocationNetworking.m of Apple: NSURLSession with a delegate; here a worker block and src/trustd/http.c).
 * The same rules: at most 10 responder entries, at most 3 requests, http only, GET when the request fits in 255 bytes of URL (RFC 5019) else POST,
 * 3 s for a request, the next responder when an answer does not validate, the Cache-Control max-age (1 h .. 7 days, default 1 day) bounds the cache time,
 * a host that timed out twice is skipped for a minute.
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecCertificatePriv.h>
#include <Security/SecCertificateInternal.h>
#include <dispatch/dispatch.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "trust/trustd/SecRevocationNetworking.h"
#include "trust/trustd/SecRevocationServer.h"
#include "trust/trustd/SecTrustServer.h"
#include "trust/trustd/SecOCSPRequest.h"
#include "trust/trustd/SecOCSPResponse.h"
#include "utilities/debugging.h"
#include "http.h"

#define OCSP_REQUEST_THRESHOLD 10
#define MAX_TASKS 3
#define MAX_TIMEOUTS 2
#define TIMEOUT_BACKOFF 60
#define MAX_AGE_DEFAULT (60.0 * 60.0 * 24.0)
#define MAX_AGE_MIN (60.0 * 60.0)
#define MAX_AGE_MAX (60.0 * 60.0 * 24.0 * 7)
#define FETCH_TIMEOUT 3.0

/* hosts that timed out: counter and time of the last timeout */
static struct { char host[128]; int count; time_t last; } hosts[16];
static dispatch_queue_t hostq;

static dispatch_once_t hostonce;
static void host_init(void) { dispatch_once(&hostonce, ^{ hostq = dispatch_queue_create("trustd fetch hosts", DISPATCH_QUEUE_SERIAL); }); }
/* shared with caissuer.c: the same table of hosts that timed out (Apple's TrustURLSessionDelegate keeps one for both) */
bool pear_host_skipped(const char *h) {
	host_init();
	__block bool skip = false;
	dispatch_sync(hostq, ^{
		for (int i = 0; i < 16; i++)
			if (!strcmp(hosts[i].host, h) && hosts[i].count >= MAX_TIMEOUTS && time(NULL) - hosts[i].last < TIMEOUT_BACKOFF) skip = true;
	});
	return skip;
}
void pear_host_result(const char *h, bool timedout) {
	host_init();
	dispatch_sync(hostq, ^{
		int free_ix = -1;
		for (int i = 0; i < 16; i++) {
			if (!strcmp(hosts[i].host, h)) {
				if (timedout) { hosts[i].count++; hosts[i].last = time(NULL); } else hosts[i].host[0] = 0;
				return;
			}
			if (!hosts[i].host[0] && free_ix < 0) free_ix = i;
		}
		if (timedout && free_ix >= 0) { strlcpy(hosts[free_ix].host, h, sizeof hosts[0].host); hosts[free_ix].count = 1; hosts[free_ix].last = time(NULL); }
	});
}

static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
/* base64 of the request, percent-encoded as Apple does it (every delimiter of RFC 3986 2.2 is escaped: + / = become %2B %2F %3D) */
static char *request_path(const uint8_t *d, size_t n) {
	char *o = malloc(n * 2 + 16), *p = o;
	for (size_t i = 0; i < n; i += 3) {
		uint32_t v = (uint32_t)d[i] << 16 | (i + 1 < n ? (uint32_t)d[i + 1] << 8 : 0) | (i + 2 < n ? d[i + 2] : 0);
		char c[4] = { b64[v >> 18 & 63], b64[v >> 12 & 63], i + 1 < n ? b64[v >> 6 & 63] : '=', i + 2 < n ? b64[v & 63] : '=' };
		for (int k = 0; k < 4; k++) {
			if (c[k] == '+') { memcpy(p, "%2B", 3); p += 3; }
			else if (c[k] == '/') { memcpy(p, "%2F", 3); p += 3; }
			else if (c[k] == '=') { memcpy(p, "%3D", 3); p += 3; }
			else *p++ = c[k];
		}
	}
	*p = 0;
	return o;
}

static void finish(SecORVCRef orvc, SecPathBuilderRef builder) {
	SecORVCUpdatePVC(orvc);
	if (0 == SecPathBuilderDecrementAsyncJobCount(builder)) {
		dispatch_async(SecPathBuilderGetQueue(builder), ^{ SecPathBuilderStep(builder); });
	}
}

bool SecORVCBeginFetches(SecORVCRef orvc, SecCertificateRef cert) {
	CFArrayRef responders = SecCertificateGetOCSPResponders(cert);
	CFIndex count = responders ? CFArrayGetCount(responders) : 0;
	if (count > OCSP_REQUEST_THRESHOLD) {
		secnotice("rvc", "too many OCSP responder entries (%ld)", (long)count);
		orvc->done = true;
		return true;
	}
	/* the URLs we will try: http only */
	CFMutableArrayRef uris = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
	for (CFIndex i = 0; i < count && CFArrayGetCount(uris) < MAX_TASKS; i++) {
		CFURLRef u = CFArrayGetValueAtIndex(responders, i);
		CFStringRef s = u ? CFURLGetString(u) : NULL;
		if (s && CFStringHasPrefix(s, CFSTR("http://"))) CFArrayAppendValue(uris, u);
		else secnotice("http", "skipping unsupported scheme");
	}
	if (CFArrayGetCount(uris) == 0 || !orvc->ocspRequest) {
		CFRelease(uris);
		orvc->done = true;
		return true;
	}
	CFRetain(orvc);
	dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
		for (CFIndex i = 0; i < CFArrayGetCount(uris) && !orvc->done && orvc->builder; i++) {
			CFURLRef uri = CFArrayGetValueAtIndex(uris, i);
			char url[1024], host[128] = "";
			if (!CFStringGetCString(CFURLGetString(uri), url, sizeof url, kCFStringEncodingUTF8)) continue;
			CFStringRef h = CFURLCopyHostName(uri);
			if (h) { CFStringGetCString(h, host, sizeof host, kCFStringEncodingUTF8); CFRelease(h); }
			if (host[0] && pear_host_skipped(host)) { secnotice("http", "skipping host due to too many recent timeouts: %s", host); continue; }
			CFDataRef der = SecOCSPRequestGetDER(orvc->ocspRequest);
			if (!der) break;
			orvc->responder = uri;
			char *reqpath = request_path(CFDataGetBytePtr(der), (size_t)CFDataGetLength(der));
			uint8_t *resp = NULL; size_t rlen = 0; double maxage = -1;
			int r;
			size_t ul = strlen(url);
			if (ul + 1 + strlen(reqpath) < 256) {	/* RFC 5019: GET when the whole URL is at most 255 bytes */
				char full[1400];
				snprintf(full, sizeof full, "%s%s%s", url, url[ul - 1] == '/' ? "" : "/", reqpath);
				r = pear_http_fetch(full, NULL, 0, FETCH_TIMEOUT, &resp, &rlen, &maxage);
			} else {
				r = pear_http_fetch(url, CFDataGetBytePtr(der), (size_t)CFDataGetLength(der), FETCH_TIMEOUT, &resp, &rlen, &maxage);
			}
			free(reqpath);
			if (r == -6) { secnotice("http", "skipping SSRF-denied destination for OCSPFetchDelegate: %s", url); continue; }
			if (host[0]) pear_host_result(host, r == -2 || r == -4);
			if (r != 0) { secnotice("rvc", "Failed to download ocsp response %s (%d)", url, r); continue; }
			CFDataRef rd = CFDataCreate(NULL, resp, (CFIndex)rlen);
			free(resp);
			SecOCSPResponseRef ocsp = rd ? SecOCSPResponseCreate(rd) : NULL;
			if (rd) CFRelease(rd);
			if (!ocsp) { secnotice("rvc", "not an OCSP response from %s", url); continue; }
			CFTimeInterval age = (maxage >= MAX_AGE_MIN && maxage <= MAX_AGE_MAX) ? maxage : MAX_AGE_DEFAULT;
			SecORVCConsumeOCSPResponse(orvc, ocsp, age, true, false);
		}
		SecPathBuilderRef builder = orvc->builder;	/* gone when the evaluation ended meanwhile */
		if (builder) {
			orvc->done = true;
			finish(orvc, builder);
		}
		CFRelease(uris);
		CFRelease(orvc);
	});
	return false;
}

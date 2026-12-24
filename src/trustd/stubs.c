/*
 * What Apple writes in closed frameworks (TrustAnalytics, SwiftCRLite, Seatbelt) or in files we port elsewhere, and trustd's C code calls.  What is left here: the
 * variant switches (the Mac's values), the feature flags (the Mac's FeatureFlags/Domain/Security.plist), the Valid snapshot of the bundle, local no-ops for the analytics
 * reports (nothing is sent), the anchor-source questions of TrustAnalytics (early anchor expiration, off), CRLite (off), the sandbox call.  The rest is in otapki.c,
 * pinning.m, validupdate.m, asset.m, anchors.c, ocspfetch.c, caissuer.c, and in Apple's own .m files compiled as they are (build.sh).
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecCertificatePriv.h>
#include <Security/SecCertificateInternal.h>
#include "trust/trustd/OTATrustUtilities.h"
#include "trust/trustd/SecPinningDb.h"
#include "trust/trustd/trustdVariants.h"
#include "trust/trustd/trustdFileLocations.h"
#include "trust/trustd/SecCAIssuerRequest.h"
#include "trust/trustd/SecRevocationNetworking.h"
#include "trust/trustd/SecTrustStoreServer.h"
#include "trust/trustd/SecTrustExceptionResetCount.h"
#include "trust/trustd/SecTrustLoggingServer.h"
#include <mach/mach_time.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <uuid/uuid.h>
#include <membership.h>
#include <dispatch/dispatch.h>
#include "OSX/sec/ipc/securityd_client.h"

/* -- what this trustd may do (trustdVariants.m) -- */
bool TrustdVariantAllowsAnalytics(void) { return TrustdVariantAllowsFileWrite(); }	/* Apple: macOS has it (trustdVariants.m); the reports themselves go nowhere here (TrustdHealthAnalytics* below) */
bool TrustdVariantAllowsFileWrite(void) { return true; }
bool TrustdVariantAllowsKeychain(void) { return TrustdVariantAllowsFileWrite(); }	/* Apple: user and admin trust settings, keychain certificate sources */
bool TrustdVariantAllowsMobileAsset(void) { return true; }	/* the supplementals asset is read (otapki.c) and fetched (asset.c) as Apple's MobileAsset client does */
bool TrustdVariantAllowsNetwork(void) { return true; }
bool TrustdVariantHasCertificatesBundle(void) { return true; }
bool TrustdVariantLowMemoryDevice(void) { return false; }
bool TrustdVariantPrivateServerOS(void) { return false; }

/* -- where trustd keeps its files: Apple's trustdFileLocations.m, compiled as it is (build.sh; the layout was checked on macOS 26.7.2 with ls -leO) --
 * Only the user directory name needs a hand: mbr_uid_to_uuid (membership(3), opendirectoryd) knows the UUID of a user the directory service has; a user
 * that no directory knows gets what libinfo gives such a user, FFFFEEEE-DDDD-CCCC-BBBB-AAAA<uid> (what the Mac gives _trustd: ...0000011A).  build.sh compiles
 * trustdFileLocations.m with -Dmbr_uid_to_uuid=pear_mbr_uid_to_uuid. */
extern int mbr_uid_to_uuid(uid_t uid, uuid_t uu);
#undef mbr_uid_to_uuid
int pear_mbr_uid_to_uuid(uid_t uid, uuid_t uuid) {
	if (mbr_uid_to_uuid(uid, uuid) == 0) return 0;
	static const uint8_t pre[12] = { 0xff, 0xff, 0xee, 0xee, 0xdd, 0xdd, 0xcc, 0xcc, 0xbb, 0xbb, 0xaa, 0xaa };
	memcpy(uuid, pre, 12);
	uuid[12] = (uint8_t)(uid >> 24); uuid[13] = (uint8_t)(uid >> 16); uuid[14] = (uint8_t)(uid >> 8); uuid[15] = (uint8_t)uid;
	return 0;
}

/* -- the over-the-air trust store: otapki.c (the lists, versions, kill switches); here the Valid snapshot and what the asset download (asset.c) owns -- */
/* The bundle's Valid snapshot, as Apple's OTAPKI reads it: Resources/ValidUpdate.plist (Version, Format, Generation) and Resources/valid.sqlite3 (the
 * snapshot SecRevocationDb copies into the vault when it is newer than the database). */
extern const char *pearos_trust_resources(void);
static CFIndex validUpdateField(CFStringRef key) {
	char path[1100];
	snprintf(path, sizeof path, "%s/ValidUpdate.plist", pearos_trust_resources());
	FILE *f = fopen(path, "r");
	if (!f) return 0;
	CFMutableDataRef d = CFDataCreateMutable(NULL, 0);
	char buf[4096]; size_t n;
	while ((n = fread(buf, 1, sizeof buf, f)) > 0) CFDataAppendBytes(d, (UInt8 *)buf, n);
	fclose(f);
	CFIndex v = 0;
	CFPropertyListRef p = CFPropertyListCreateWithData(NULL, d, kCFPropertyListImmutable, NULL, NULL);
	if (p && CFGetTypeID(p) == CFDictionaryGetTypeID()) {
		CFNumberRef num = CFDictionaryGetValue(p, key);
		if (num && CFGetTypeID(num) == CFNumberGetTypeID()) CFNumberGetValue(num, kCFNumberCFIndexType, &v);
	}
	if (p) CFRelease(p);
	CFRelease(d);
	return v;
}
const char *SecOTAPKIGetValidDatabaseSnapshot(SecOTAPKIRef r) {
	(void)r;
	static char path[1100];
	snprintf(path, sizeof path, "%s/valid.sqlite3", pearos_trust_resources());
	return access(path, R_OK) == 0 ? path : NULL;
}
CFIndex SecOTAPKIGetValidSnapshotVersion(SecOTAPKIRef r) { (void)r; return validUpdateField(CFSTR("Version")); }
CFIndex SecOTAPKIGetValidSnapshotFormat(SecOTAPKIRef r) { (void)r; return validUpdateField(CFSTR("Format")); }
CFIndex SecOTAPKIGetValidSnapshotGeneration(SecOTAPKIRef r) { (void)r; return validUpdateField(CFSTR("Generation")); }
CFDictionaryRef SecOTAPKICopyAnchorLookupTable(SecOTAPKIRef r) { (void)r; return NULL; }	/* anchors.c keeps the table */
const char *SecOTAPKIGetAnchorTable(SecOTAPKIRef r) { (void)r; return NULL; }
dispatch_queue_t SecTrustServerGetWorkloop(void) {
	static dispatch_queue_t q;
	static dispatch_once_t once;
	dispatch_once(&once, ^{ q = dispatch_queue_create("trust server", DISPATCH_QUEUE_SERIAL); });
	return q;
}

/* -- pinning: pinning.m -- */

/* -- network: OCSP in ocspfetch.c, CA issuers in caissuer.c -- */

/* -- trust settings, exceptions, CA revocation additions, transparent connection pins, exception reset count: Apple's SecTrustStoreServer.m and SecTrustExceptionResetCount.m, compiled as they are (build.sh) -- */

/* -- logging and telemetry -- */
uint64_t TimeSinceSystemStartup(void) { static mach_timebase_info_data_t tb; if (!tb.denom) mach_timebase_info(&tb); return mach_absolute_time() * tb.numer / tb.denom / 1000000000u; }
uint64_t TimeSinceProcessLaunch(void) {
	static uint64_t start;
	static mach_timebase_info_data_t tb;
	if (!tb.denom) mach_timebase_info(&tb);
	uint64_t now = mach_absolute_time() * tb.numer / tb.denom;
	if (!start) start = now;
	return now - start;
}
void TrustdHealthAnalyticsLogErrorCodeForDatabase(int d, int o, int t, int64_t code) { (void)d; (void)o; (void)t; (void)code; }
void TrustdHealthAnalyticsLogErrorCode(int ev, int t, OSStatus code) { (void)ev; (void)t; (void)code; }
void TrustdHealthAnalyticsLogEvaluationCompleted(void) {}
bool SecNetworkingAnalyticsReport(CFStringRef name, void *attrs, CFErrorRef *e) { (void)name; (void)attrs; (void)e; return true; }
void DisableLocalization(void) {}
void SecAutoreleaseInvokeWithPool(void (^block)(void)) { extern void *objc_autoreleasePoolPush(void); extern void objc_autoreleasePoolPop(void *); void *p = objc_autoreleasePoolPush(); block(); objc_autoreleasePoolPop(p); }
/* feature flags: the defaults of a release build */
bool _SecTrustQWACValidationEnabled(void) { return false; }
bool _SecTrustRemoveOldSystemAnchorSource(void) { return true; }	/* FeatureFlags/Domain/Security.plist of macOS 26.7.2: DevelopmentPhase FeatureComplete */
bool _SecTrustRemoveOldAppleAnchorSource(void) { return false; }
bool _SecTrustUseCRLite(void) { return false; }
bool _SecTrustUseCRLiteEnforcement(void) { return false; }
/* early anchor expiry: trustd of macOS 26.7.2 applies it only when the feature flag (on) AND SecIsInternalRelease() (FUN_1000390f6 of trustd); that is false on every
 * customer Mac, so a Mac never expires an anchor early.  A pearOS is not an Apple-internal system either.  (tests/e2e/early-expiry-pki.sh) */
bool _SecTrustEarlyAnchorExpirationEnabled(void) { return false; }
bool _SecDebVerboseDatabaseLoggingIsEnabled(void) { return false; }
void TrustdHealthAnalyticsLogSuccess(int ev) { (void)ev; }
/* certificate transparency: Apple's CertificateTransparency.m, compiled as it is (build.sh) */
/* telemetry about trust anchors (TrustAnalytics): none */
TAAnchorSource TAGetAnchorSource(void *builder, void *certificate) { (void)builder; (void)certificate; return 0; }
CFStringRef TACopySigningIdentifier(void *builder) { (void)builder; return CFSTR(""); }
CFStringRef TAAnchorSourceCopyDescription(TAAnchorSource s) { (void)s; return CFSTR(""); }
/* no Valid / CRLite database */
#include "trust/trustd/SecRevocationCRLite.h"
CFDictionaryRef SecCRLiteInfoCopyInfo(SecCRLiteInfoRef v) { (void)v; return NULL; }
/* darwinator has no Seatbelt: trustd asks for its sandbox profile and goes on */
int sandbox_init_with_parameters(const char *profile, uint64_t flags, const char *const parameters[], char **errorbuf) { (void)profile; (void)flags; (void)parameters; (void)errorbuf; return 0; }

/*
 * What Apple writes in Objective-C (or in frameworks that are not open) and trustd's C code calls: here plain C, mostly "not available".
 * What this leaves out: revocation (OCSP / CRL fetch, Valid database), fetching intermediates (AIA), certificate transparency, pinning,
 * user and admin trust settings migration, telemetry.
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

/* -- what this trustd may do (trustdVariants.m) -- */
bool TrustdVariantAllowsAnalytics(void) { return false; }
bool TrustdVariantAllowsFileWrite(void) { return true; }
bool TrustdVariantAllowsKeychain(void) { return false; }
bool TrustdVariantAllowsMobileAsset(void) { return false; }
bool TrustdVariantAllowsNetwork(void) { return false; }
bool TrustdVariantHasCertificatesBundle(void) { return true; }
bool TrustdVariantLowMemoryDevice(void) { return false; }
bool TrustdVariantPrivateServerOS(void) { return false; }

/* -- where trustd keeps its files (trustdFileLocations.m): the system trustd in /private/var/protected/trustd, an agent in the user's Library -- */
/* On the Mac: true for root and _trustd.  Its only other use is "owner of the Valid revocation database" (SecRevocationDb.c: isDbOwner), which here has no
 * updates, and creating it leaves sqlite busy for ever on this system (not yet understood): so no trustd owns it. */
bool SecOTAPKIIsSystemTrustd(void) { return false; }

static CFURLRef dirURL(const char *base, const char *sub, CFStringRef name) {
	char dir[1024], file[512] = "", path[1600];
	snprintf(dir, sizeof dir, "%s%s", base, sub);
	for (char *p = dir + 1; (p = strchr(p, '/')); p++) { *p = 0; mkdir(dir, 0755); *p = '/'; }
	mkdir(dir, 0755);
	if (name) CFStringGetCString(name, file, sizeof file, kCFStringEncodingUTF8);
	snprintf(path, sizeof path, "%s/%s", dir, file);
	return CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)path, (CFIndex)strlen(path), false);
}

static const char *home(void) {
	const char *h = getenv("HOME");
	if (h && *h) return h;
	struct passwd *pw = getpwuid(getuid());
	return pw ? pw->pw_dir : "/var/empty";
}

CFURLRef SecCopyURLForFileInPrivateTrustdDirectory(CFStringRef name) {
	return getuid() == 0 ? dirURL("/private/var/protected/trustd", "/private", name) : dirURL(home(), "/Library/trustd", name);
}
CFURLRef SecCopyURLForFileInPrivateUserTrustdDirectory(CFStringRef name) { return dirURL(home(), "/Library/trustd", name); }
CFURLRef SecCopyURLForFileInProtectedTrustdDirectory(CFStringRef name) { return SecCopyURLForFileInPrivateTrustdDirectory(name); }
CFURLRef SecCopyURLForFileInRevocationInfoDirectory(CFStringRef name) { return dirURL("/private/var/protected/trustd", "/valid", name); }

static void withPath(CFURLRef url, void (^op)(const char *)) {
	char p[1600];
	if (url && CFURLGetFileSystemRepresentation(url, false, (UInt8 *)p, sizeof p)) op(p);
	if (url) CFRelease(url);
}
void WithPathInRevocationInfoDirectory(CFStringRef n, void (^op)(const char *)) { withPath(SecCopyURLForFileInRevocationInfoDirectory(n), op); }
void WithPathInPrivateUserTrustdDirectory(CFStringRef n, void (^op)(const char *)) { withPath(SecCopyURLForFileInPrivateUserTrustdDirectory(n), op); }
void WithPathInPrivateTrustdDirectory(CFStringRef n, void (^op)(const char *)) { withPath(SecCopyURLForFileInPrivateTrustdDirectory(n), op); }
void WithPathInProtectedTrustdDirectory(CFStringRef n, void (^op)(const char *)) { withPath(SecCopyURLForFileInProtectedTrustdDirectory(n), op); }
void FixTrustdFilePermissions(void) {}
bool TrustdChangeFileProtectionToClassD(const char *filename, CFErrorRef *error) { (void)filename; (void)error; return true; }

/* the user's UUID as membership(3) gives it when no directory knows the user: FFFFEEEE-DDDD-CCCC-BBBB-AAAA<uid> */
CFDataRef SecCopyUUIDDataForUID(uid_t uid) {
	uint8_t u[16] = { 0xff, 0xff, 0xee, 0xee, 0xdd, 0xdd, 0xcc, 0xcc, 0xbb, 0xbb, 0xaa, 0xaa, (uint8_t)(uid >> 24), (uint8_t)(uid >> 16), (uint8_t)(uid >> 8), (uint8_t)uid };
	return CFDataCreate(NULL, u, sizeof u);
}

/* -- the over-the-air trust store (OTATrustUtilities.m): none -- */
SecOTAPKIRef SecOTAPKICopyCurrentOTAPKIRef(void) { return NULL; }
CFSetRef SecOTAPKICopyRevokedListSet(SecOTAPKIRef r) { (void)r; return NULL; }
CFSetRef SecOTAPKICopyDistrustedList(SecOTAPKIRef r) { (void)r; return NULL; }
CFDictionaryRef SecOTAPKICopyAllowList(SecOTAPKIRef r) { (void)r; return NULL; }
CFArrayRef SecOTAPKICopyAllowListForAuthKeyID(SecOTAPKIRef r, CFStringRef k) { (void)r; (void)k; return NULL; }
CFDictionaryRef SecOTAPKICopyEVPolicyToAnchorMapping(SecOTAPKIRef r) { (void)r; return NULL; }
CFDictionaryRef SecOTAPKICopyAnchorLookupTable(SecOTAPKIRef r) { (void)r; return NULL; }
const char *SecOTAPKIGetAnchorTable(SecOTAPKIRef r) { (void)r; return NULL; }
const char *SecOTAPKIGetValidDatabaseSnapshot(SecOTAPKIRef r) { (void)r; return NULL; }
CFIndex SecOTAPKIGetValidSnapshotVersion(SecOTAPKIRef r) { (void)r; return 0; }
CFIndex SecOTAPKIGetValidSnapshotFormat(SecOTAPKIRef r) { (void)r; return 0; }
CFIndex SecOTAPKIGetValidSnapshotGeneration(SecOTAPKIRef r) { (void)r; return 0; }
dispatch_queue_t SecTrustServerGetWorkloop(void) {
	static dispatch_queue_t q;
	static dispatch_once_t once;
	dispatch_once(&once, ^{ q = dispatch_queue_create("trust server", DISPATCH_QUEUE_SERIAL); });
	return q;
}
CFDictionaryRef SecOTAPKICreateTrustedCTLogsDictionaryFromArray(CFArrayRef a) { (void)a; return NULL; }
CFDictionaryRef SecOTAPKICopyCurrentTrustedCTLogs(CFErrorRef *e) { (void)e; return CFDictionaryCreate(NULL, NULL, NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks); }
CFDictionaryRef SecOTAPKICopyTrustedCTLogs(void) { return SecOTAPKICopyCurrentTrustedCTLogs(NULL); }
CFDictionaryRef SecOTAPKICopyNonTlsTrustedCTLogs(void) { return SecOTAPKICopyCurrentTrustedCTLogs(NULL); }
CFDictionaryRef SecOTAPKICopyCTLogForKeyID(CFDataRef k, CFErrorRef *e) { (void)k; (void)e; return NULL; }
CFStringRef SecOTAPKICopyCurrentTrustStoreAssetVersion(CFErrorRef *e) { (void)e; return NULL; }
CFStringRef SecOTAPKICopyCurrentTrustStoreContentDigest(CFErrorRef *e) { (void)e; return NULL; }
uint64_t SecOTAPKIGetCurrentTrustStoreVersion(CFErrorRef *e) { (void)e; return 0; }
uint64_t SecOTATrustSupplementalsGetCurrentAssetVersion(CFErrorRef *e) { (void)e; return 0; }
uint64_t SecOTAPKISignalNewSupplementalsAsset(CFErrorRef *e) { (void)e; return 0; }
uint64_t SecOTASecExperimentGetNewAsset(CFErrorRef *e) { (void)e; return 0; }
CFDictionaryRef SecOTASecExperimentCopyAsset(CFErrorRef *e) { (void)e; return NULL; }
bool SecOTAPKIAssetStalenessLessThanSeconds(CFTimeInterval s) { (void)s; return true; }
const CFStringRef kOTAPKIKillSwitchCT = CFSTR("CTKillSwitch");
const CFStringRef kOTAPKIKillSwitchNonTLSCT = CFSTR("NonTLSCTKillSwitch");
bool SecOTAPKIKillSwitchEnabled(CFStringRef k) { (void)k; return true; }

/* -- pinning (SecPinningDb.m): no rules -- */
const CFStringRef kSecPinningDbKeyHostname = CFSTR("PinningHostname");
const CFStringRef kSecPinningDbKeyPolicyName = CFSTR("PinningPolicyName");
const CFStringRef kSecPinningDbKeyRules = CFSTR("PinningPolicyRules");
const CFStringRef kSecPinningDbKeyTransparentConnection = CFSTR("PinningTransparentConnection");
void SecPinningDbInitialize(void) {}
CFDictionaryRef SecPinningDbCopyMatching(CFDictionaryRef q) { (void)q; return NULL; }

/* -- network: never; "false" = nothing was started, the caller goes on -- */
bool SecCAIssuerCopyParents(SecCertificateRef c, void *context, void (*callback)(void *, CFArrayRef)) { (void)c; callback(context, NULL); return true; }
bool SecORVCBeginFetches(SecORVCRef orvc, SecCertificateRef cert) { (void)orvc; (void)cert; return false; }

/* -- trust settings and exceptions kept by the Objective-C half -- */
bool _SecTrustStoreSetCTExceptions(CFStringRef a, CFDictionaryRef d, CFErrorRef *e) { (void)a; (void)d; (void)e; return false; }
CFDictionaryRef _SecTrustStoreCopyCTExceptions(CFStringRef a, CFErrorRef *e) { (void)a; (void)e; return NULL; }
bool _SecTrustStoreSetCARevocationAdditions(CFStringRef a, CFDictionaryRef d, CFErrorRef *e) { (void)a; (void)d; (void)e; return false; }
CFDictionaryRef _SecTrustStoreCopyCARevocationAdditions(CFStringRef a, CFErrorRef *e) { (void)a; (void)e; return NULL; }
bool _SecTrustStoreSetTransparentConnectionPins(CFStringRef a, CFArrayRef p, CFErrorRef *e) { (void)a; (void)p; (void)e; return false; }
CFArrayRef _SecTrustStoreCopyTransparentConnectionPins(CFStringRef a, CFErrorRef *e) { (void)a; (void)e; return NULL; }
void _SecTrustStoreMigrateConfigurations(void) {}
void _SecTrustStoreMigrateTrustSettings(void) {}
void SecTrustStoreMigratePropertyListBlock(uid_t uid, CFPropertyListRef p, CFDictionaryRef c, void (^done)(bool, CFErrorRef)) { (void)uid; (void)p; (void)c; done(false, NULL); }
bool SecTrustStoreMigratePropertyList(uid_t uid, CFPropertyListRef p, CFDictionaryRef c, CFErrorRef *e) { (void)uid; (void)p; (void)c; (void)e; return false; }
uint64_t SecTrustServerGetExceptionResetCount(CFErrorRef *e) { (void)e; return 0; }
bool SecTrustServerIncrementExceptionResetCount(CFErrorRef *e) { (void)e; return false; }
void SecTrustServerMigrateExceptionsResetCount(void) {}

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
bool _SecTrustRemoveOldSystemAnchorSource(void) { return false; }
bool _SecTrustRemoveOldAppleAnchorSource(void) { return false; }
bool _SecTrustUseCRLite(void) { return false; }
bool _SecTrustUseCRLiteEnforcement(void) { return false; }
bool _SecTrustEarlyAnchorExpirationEnabled(void) { return false; }
bool _SecDebVerboseDatabaseLoggingIsEnabled(void) { return false; }
void TrustdHealthAnalyticsLogSuccess(int ev) { (void)ev; }
/* certificate transparency is not checked (CertificateTransparency.m) */
void SecPolicyCheckCT(SecPVCRef pvc) { (void)pvc; }
bool SecPolicyCheckNonTlsCT(SecPVCRef pvc) { (void)pvc; return true; }
bool SecValidShouldDowngrade(void) { return false; }
bool SecValidUpdateRequest(dispatch_queue_t q, CFStringRef s, CFIndex v) { (void)q; (void)s; (void)v; return false; }
bool SecValidUpdateUpdateNow(dispatch_queue_t q, CFStringRef s, CFIndex v, Boolean f) { (void)q; (void)s; (void)v; (void)f; return false; }
/* telemetry about trust anchors (TrustAnalytics): none */
TAAnchorSource TAGetAnchorSource(void *builder, void *certificate) { (void)builder; (void)certificate; return 0; }
CFStringRef TACopySigningIdentifier(void *builder) { (void)builder; return CFSTR(""); }
CFStringRef TAAnchorSourceCopyDescription(TAAnchorSource s) { (void)s; return CFSTR(""); }
/* no Valid / CRLite database */
#include "trust/trustd/SecRevocationCRLite.h"
CFDictionaryRef SecCRLiteInfoCopyInfo(SecCRLiteInfoRef v) { (void)v; return NULL; }
/* darwinator has no Seatbelt: trustd asks for its sandbox profile and goes on */
int sandbox_init_with_parameters(const char *profile, uint64_t flags, const char *const parameters[], char **errorbuf) { (void)profile; (void)flags; (void)parameters; (void)errorbuf; return 0; }
/* The OCSP response cache and the cache of fetched intermediates (SecOCSPCache.c, SecCAIssuerCache.c) keep what the network gave; this trustd
 * fetches nothing.  (Built, the OCSP cache stays "busy" for ever on this system: the cause is not yet found.) */
#include "trust/trustd/SecOCSPCache.h"
#include "trust/trustd/SecCAIssuerCache.h"
void SecOCSPCacheReplaceResponse(SecOCSPResponseRef old, SecOCSPResponseRef response, CFURLRef uri, CFAbsoluteTime time) { (void)old; (void)response; (void)uri; (void)time; }
SecOCSPResponseRef SecOCSPCacheCopyMatching(SecOCSPRequestRef request, CFURLRef uri) { (void)request; (void)uri; return NULL; }
SecOCSPResponseRef SecOCSPCacheCopyMatchingWithMinInsertTime(SecOCSPRequestRef request, CFURLRef uri, CFAbsoluteTime minInsertTime) { (void)request; (void)uri; (void)minInsertTime; return NULL; }
bool SecOCSPCacheFlush(CFErrorRef *error) { (void)error; return true; }
void SecCAIssuerCacheClear(void) {}

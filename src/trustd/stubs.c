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
#include <membership.h>
#include <dispatch/dispatch.h>
#include "OSX/sec/ipc/securityd_client.h"

/* -- what this trustd may do (trustdVariants.m) -- */
bool TrustdVariantAllowsAnalytics(void) { return false; }
bool TrustdVariantAllowsFileWrite(void) { return true; }
bool TrustdVariantAllowsKeychain(void) { return false; }
bool TrustdVariantAllowsMobileAsset(void) { return false; }
bool TrustdVariantAllowsNetwork(void) { return true; }
bool TrustdVariantHasCertificatesBundle(void) { return true; }
bool TrustdVariantLowMemoryDevice(void) { return false; }
bool TrustdVariantPrivateServerOS(void) { return false; }

/* -- where trustd keeps its files: a port of trustdFileLocations.m (the layout is Apple's, checked on macOS 26.7.2 with ls -leO) --
 *   /private/var/protected/trustd                  owner _trustd (282), 0755: Valid db (valid.sqlite3), pinningrules.sqlite3, SupplementalsAssets/, AutoAsset.plist
 *   /private/var/protected/trustd/private           0777: Admin.plist, CARevocation.plist, CTExceptions.plist, TrustStore.sqlite3, ...
 *   /private/var/protected/trustd/private/<UUID>    0700, owner = the user of that trustd: TrustSettings.plist, ocspcache.sqlite3, caissuercache.sqlite3
 * The image makes the first two (a user other than root cannot write /private/var/protected); the system trustd fixes the owner and mode as Apple's does. */
bool SecOTAPKIIsSystemTrustd(void) {
	static bool result;
	static dispatch_once_t once;
	dispatch_once(&once, ^{ result = getuid() == 282 || (getuid() == 0 && gTrustd != NULL); });	/* TRUSTD_ROLE_ACCOUNT, or root running as trustd */
	return result;
}

static void mkpath(const char *path, mode_t mode) {	/* mkpath_np(3) */
	char dir[1024];
	snprintf(dir, sizeof dir, "%s", path);
	for (char *p = dir + 1; (p = strchr(p, '/')); p++) { *p = 0; mkdir(dir, mode); *p = '/'; }
	mkdir(dir, mode);
}

/* membership(3) knows the UUID of a user; a user no directory knows gets FFFFEEEE-DDDD-CCCC-BBBB-AAAA<uid> (what the Mac gives _trustd: ...0000011A) */
static bool uuidForUID(uid_t uid, uuid_t uuid) {
	if (mbr_uid_to_uuid(uid, uuid) == 0) return true;
	static const uint8_t pre[12] = { 0xff, 0xff, 0xee, 0xee, 0xdd, 0xdd, 0xcc, 0xcc, 0xbb, 0xbb, 0xaa, 0xaa };
	memcpy(uuid, pre, 12);
	uuid[12] = (uint8_t)(uid >> 24); uuid[13] = (uint8_t)(uid >> 16); uuid[14] = (uint8_t)(uid >> 8); uuid[15] = (uint8_t)uid;
	return true;
}
CFDataRef SecCopyUUIDDataForUID(uid_t uid) {
	uuid_t u;
	return uuidForUID(uid, u) ? CFDataCreate(NULL, u, sizeof(uuid_t)) : NULL;
}
CFStringRef SecCopyUUIDStringForUID(uid_t uid) {
	uuid_t u;
	char s[40];
	if (!uuidForUID(uid, u)) return NULL;
	uuid_unparse_upper(u, s);
	return CFStringCreateWithCString(NULL, s, kCFStringEncodingUTF8);
}

static CFURLRef pathURL(const char *dir, CFStringRef name) {
	char file[512] = "", path[1700];
	if (name) CFStringGetCString(name, file, sizeof file, kCFStringEncodingUTF8);
	snprintf(path, sizeof path, "%s/%s", dir, file);
	return CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)path, (CFIndex)strlen(path), false);
}
#define PROTECTED "/private/var/protected/trustd"
CFURLRef SecCopyURLForFileInProtectedTrustdDirectory(CFStringRef name) {
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		mkpath(PROTECTED, 0777);	/* a trustd that is not the system's creates it wide open */
		if (SecOTAPKIIsSystemTrustd()) { chown(PROTECTED, getuid(), getuid()); chmod(PROTECTED, 0755); }
	});
	return pathURL(PROTECTED, name);
}
CFURLRef SecCopyURLForFileInPrivateTrustdDirectory(CFStringRef name) {
	static dispatch_once_t once;
	dispatch_once(&once, ^{ CFRelease(SecCopyURLForFileInProtectedTrustdDirectory(NULL)); mkpath(PROTECTED "/private", 0777); chmod(PROTECTED "/private", 0777); });
	return pathURL(PROTECTED "/private", name);
}
CFURLRef SecCopyURLForFileInPrivateUserTrustdDirectory(CFStringRef name) {
	static char dir[1024];
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		CFStringRef u = SecCopyUUIDStringForUID(geteuid());
		char s[40] = "";
		if (u) { CFStringGetCString(u, s, sizeof s, kCFStringEncodingUTF8); CFRelease(u); }
		snprintf(dir, sizeof dir, PROTECTED "/private/%s", s);
		CFRelease(SecCopyURLForFileInPrivateTrustdDirectory(NULL));
		mkpath(dir, 0700); chmod(dir, 0700);
	});
	return pathURL(dir, name);
}
CFURLRef SecCopyURLForFileInRevocationInfoDirectory(CFStringRef name) { return SecCopyURLForFileInProtectedTrustdDirectory(name); }

static void withPath(CFURLRef url, void (^op)(const char *)) {
	char p[1600];
	if (url && CFURLGetFileSystemRepresentation(url, false, (UInt8 *)p, sizeof p)) op(p);
	if (url) CFRelease(url);
}
void WithPathInRevocationInfoDirectory(CFStringRef n, void (^op)(const char *)) { withPath(SecCopyURLForFileInRevocationInfoDirectory(n), op); }
void WithPathInPrivateUserTrustdDirectory(CFStringRef n, void (^op)(const char *)) { withPath(SecCopyURLForFileInPrivateUserTrustdDirectory(n), op); }
void WithPathInPrivateTrustdDirectory(CFStringRef n, void (^op)(const char *)) { withPath(SecCopyURLForFileInPrivateTrustdDirectory(n), op); }
void WithPathInProtectedTrustdDirectory(CFStringRef n, void (^op)(const char *)) { withPath(SecCopyURLForFileInProtectedTrustdDirectory(n), op); }
void FixTrustdFilePermissions(void) {}	/* trustdFileHelper only repairs the owner of files for _trustd: the image makes them right and trustd runs as _trustd */
bool TrustdChangeFileProtectionToClassD(const char *filename, CFErrorRef *error) { (void)filename; (void)error; return true; }

/* -- the over-the-air trust store (OTATrustUtilities.m): none -- */
/* The bundle's Valid snapshot, as Apple's OTAPKI reads it: Resources/ValidUpdate.plist (Version, Format, Generation) and Resources/valid.sqlite3 (the
 * snapshot SecRevocationDb copies into the vault when it is newer than the database).  The reference is a CF object only so that CFRelease works. */
extern const char *pearos_trust_resources(void);
static CFTypeRef otapki;
SecOTAPKIRef SecOTAPKICopyCurrentOTAPKIRef(void) {
	static dispatch_once_t once;
	dispatch_once(&once, ^{ otapki = CFSTR("pearos-otapki"); });
	return (SecOTAPKIRef)CFRetain(otapki);
}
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
/* not here: the lists of the asset (revoked, distrusted, allow lists, EV mapping, CT logs): empty */
CFSetRef SecOTAPKICopyRevokedListSet(SecOTAPKIRef r) { (void)r; return NULL; }
CFSetRef SecOTAPKICopyDistrustedList(SecOTAPKIRef r) { (void)r; return NULL; }
CFDictionaryRef SecOTAPKICopyAllowList(SecOTAPKIRef r) { (void)r; return NULL; }
CFArrayRef SecOTAPKICopyAllowListForAuthKeyID(SecOTAPKIRef r, CFStringRef k) { (void)r; (void)k; return NULL; }
CFDictionaryRef SecOTAPKICopyEVPolicyToAnchorMapping(SecOTAPKIRef r) { (void)r; return NULL; }
CFDictionaryRef SecOTAPKICopyAnchorLookupTable(SecOTAPKIRef r) { (void)r; return NULL; }
const char *SecOTAPKIGetAnchorTable(SecOTAPKIRef r) { (void)r; return NULL; }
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

/* -- network: OCSP in ocspfetch.c, CA issuers in caissuer.c -- */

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

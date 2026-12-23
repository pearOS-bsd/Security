/*
 * The over-the-air trust store of trustd (Apple: OTATrustUtilities.m, SecOTAPKI): what the system trust store (Certificates.bundle, taken from the owner's Mac by
 * macdeps) and the supplementals asset (PKITrustSupplementals, kept in /private/var/protected/trustd/SupplementalsAssets) give to the trust evaluation.
 * A port in plain C of the reading half of OTATrustUtilities.m (same files, same keys, same precedence); the download half is in asset.c.
 *
 *   Resources/EVRoots.plist                    EV policy OID -> root digests                    SecOTAPKICopyEVPolicyToAnchorMapping
 *   Resources/TrustedCTLogs.plist, _nonTLS     arrays of CT logs -> dictionary by log_id        SecOTAPKICopyTrustedCTLogs
 *   Resources/CertificatePinning.plist         the pinning rules (read by pinning.c)            SecOTAPKICopyPinningList
 *   Resources/Blocked.plist, GrayListedKeys.plist, Allowed.plist   (absent in macOS 26: the lists come with the Valid database)
 *   Resources/AssetVersion.plist               VersionNumber (trust store), MobileAssetContentVersion (supplementals)
 *   Resources/AppleCertificateAuthorities.plist, AnalyticsSamplingRates.plist
 *   SupplementalsAssets/OTAPKIContext.plist    version, last check-in, kill switches of the supplementals asset; its plists win when the asset is newer
 * Absent (no Apple data in the image): the lists are NULL, there are no EV roots (no EV treatment), no CT logs (SecPolicyCheckCT finds nothing to count).
 * Apple stops creating the OTAPKI reference when EVRoots.plist is missing (a broken install); a pearOS image without the Mac's files goes on without EV.
 * Derived from Apple's OTATrustUtilities.m (upstream/apple-Security/trust/trustd, APSL 2.0, Copyright (c) 2016-2019 Apple Inc.): behaviour, names and structure follow it.
 * Modified for pearOS (C or the system's NSURLSession instead of closed frameworks, no MobileAsset daemon): the changes are ours, BSD-2-Clause; the derived parts stay under the
 * Apple Public Source License 2.0 (http://www.opensource.apple.com/apsl/).
 * SPDX-License-Identifier: APSL-2.0 AND BSD-2-Clause
 */
#include <CoreFoundation/CoreFoundation.h>
#include <CommonCrypto/CommonDigest.h>
#include <Security/SecBase.h>
#include <Security/SecBasePriv.h>
#include "trust/trustd/OTATrustUtilities.h"
#include "trust/trustd/trustdFileLocations.h"
#include "utilities/SecCFError.h"
#include <dispatch/dispatch.h>
#include <errno.h>
#include "utilities/debugging.h"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

extern const char *pearos_trust_resources(void);

const CFStringRef kOTAPKIKillSwitchCT = CFSTR("CTKillSwitch");
const CFStringRef kOTAPKIKillSwitchNonTLSCT = CFSTR("CTKillSwitch_nonTLS");
#define kContentVersionKey CFSTR("VersionNumber")
#define kSupplementalsVersionKey CFSTR("MobileAssetContentVersion")
#define kLastCheckInKey CFSTR("MobileAssetLastCheckIn")

/* -- files -- */
static CFDataRef readFile(const char *path) {
	FILE *f = fopen(path, "r");
	if (!f) return NULL;
	CFMutableDataRef d = CFDataCreateMutable(NULL, 0);
	char buf[8192];
	size_t n;
	while ((n = fread(buf, 1, sizeof buf, f)) > 0) CFDataAppendBytes(d, (UInt8 *)buf, (CFIndex)n);
	fclose(f);
	return d;
}
static CFPropertyListRef readPlistAt(const char *path) {
	CFDataRef d = readFile(path);
	if (!d) return NULL;
	CFPropertyListRef p = CFPropertyListCreateWithData(NULL, d, kCFPropertyListImmutable, NULL, NULL);
	CFRelease(d);
	return p;
}
/* Apple: SecSystemTrustStoreCopyResourceURL(name, "plist") */
static CFPropertyListRef systemPlist(const char *name) {
	char path[1200];
	snprintf(path, sizeof path, "%s/%s.plist", pearos_trust_resources(), name);
	return readPlistAt(path);
}
static CFPropertyListRef systemPlistFile(const char *file) {
	char path[1200];
	snprintf(path, sizeof path, "%s/%s", pearos_trust_resources(), file);
	return readPlistAt(path);
}
/* Apple: GetSupplementalsAssetFileURL(filename) (SupplementalsAssets of the vault; read only here, asset.c writes) */
static void supplementalsPath(const char *file, char *out, size_t n) {
	CFURLRef u = SecCopyURLForFileInProtectedTrustdDirectory(CFSTR("SupplementalsAssets"));
	char dir[1100] = "";
	if (u) { CFURLGetFileSystemRepresentation(u, false, (UInt8 *)dir, sizeof dir); CFRelease(u); }
	snprintf(out, n, "%s/%s", dir, file);
}
static CFPropertyListRef supplementalsPlist(const char *file) {
	char path[1300];
	supplementalsPath(file, path, sizeof path);
	return readPlistAt(path);
}
/* OTAPKIContext.plist, re-read when the file changes (the system trustd writes it; the others "re-read the asset from disk periodically", Apple: UpdateSupplementalsAsset) */
static dispatch_queue_t ctxQueue;
static CFDictionaryRef ctxDict;
static struct timespec ctxMtime;
static int ctxGeneration;	/* bumped when the context was re-read: the lists that depend on it are loaded again */
static CFDictionaryRef copyContext(void) {
	static dispatch_once_t o;
	dispatch_once(&o, ^{ ctxQueue = dispatch_queue_create("com.apple.security.OTAPKIContextQueue", NULL); });
	__block CFDictionaryRef r = NULL;
	dispatch_sync(ctxQueue, ^{
		char path[1300];
		struct stat sb;
		supplementalsPath("OTAPKIContext.plist", path, sizeof path);
		bool have = stat(path, &sb) == 0;
		if (have != (ctxDict != NULL) || (have && (sb.st_mtimespec.tv_sec != ctxMtime.tv_sec || sb.st_mtimespec.tv_nsec != ctxMtime.tv_nsec))) {
			CFPropertyListRef p = have ? readPlistAt(path) : NULL;
			if (ctxDict) CFRelease(ctxDict);
			ctxDict = p && CFGetTypeID(p) == CFDictionaryGetTypeID() ? p : NULL;
			if (p && !ctxDict) CFRelease(p);
			ctxMtime = have ? sb.st_mtimespec : (struct timespec){ 0, 0 };
			ctxGeneration++;
		}
		if (ctxDict) r = CFRetain(ctxDict);
	});
	return r;
}

static uint64_t versionFrom(CFPropertyListRef p, CFStringRef key) {
	uint64_t v = 0;
	if (p && CFGetTypeID(p) == CFDictionaryGetTypeID()) {
		CFNumberRef n = CFDictionaryGetValue(p, key);
		int64_t x = 0;
		if (n && CFGetTypeID(n) == CFNumberGetTypeID() && CFNumberGetValue(n, kCFNumberSInt64Type, &x) && x > 0) v = (uint64_t)x;
	}
	return v;
}
/* Apple: GetVersionFromSystemAssetVersionPlist */
static uint64_t systemVersion(CFStringRef key) {
	CFPropertyListRef p = systemPlist("AssetVersion");
	uint64_t v = versionFrom(p, key);
	if (p) CFRelease(p);
	return v;
}
/* Apple: GetSupplementalsAssetVersion: the asset's version when newer than the system's, else the system's */
static uint64_t supplementalsVersion(void) {
	uint64_t sys = systemVersion(kSupplementalsVersionKey);
	CFPropertyListRef c = copyContext();
	uint64_t a = versionFrom(c, kSupplementalsVersionKey);
	if (c) CFRelease(c);
	return a > sys ? a : sys;
}
/* Apple: ShouldInitializeWithSupplementalsAsset */
static bool useSupplementals(void) {
	CFPropertyListRef c = copyContext();
	bool r = versionFrom(c, kSupplementalsVersionKey) > systemVersion(kSupplementalsVersionKey);
	if (c) CFRelease(c);
	return r;
}
/* Apple: InitializeKillSwitch: the on-disk context's value, false when absent */
static bool killSwitch(CFStringRef key) {
	bool r = false;
	CFPropertyListRef c = copyContext();
	if (c && CFGetTypeID(c) == CFDictionaryGetTypeID()) {
		CFBooleanRef b = CFDictionaryGetValue(c, key);
		CFNumberRef n = (CFNumberRef)b;
		if (b && CFGetTypeID(b) == CFBooleanGetTypeID()) r = CFBooleanGetValue(b);
		else if (n && CFGetTypeID(n) == CFNumberGetTypeID()) { int v = 0; CFNumberGetValue(n, kCFNumberIntType, &v); r = v != 0; }
	}
	if (c) CFRelease(c);
	return r;
}

/* -- the lists -- */
/* Apple: CFSetCreateFromPropertyList (an array of data) */
static CFSetRef setFromPlist(CFPropertyListRef p) {
	if (!p || CFGetTypeID(p) != CFArrayGetTypeID()) return NULL;
	CFMutableSetRef s = CFSetCreateMutable(NULL, 0, &kCFTypeSetCallBacks);
	for (CFIndex i = 0, n = CFArrayGetCount(p); i < n; i++) CFSetAddValue(s, CFArrayGetValueAtIndex(p, i));
	return s;
}
static CFDataRef sha256Of(CFDataRef d) {
	uint8_t h[CC_SHA256_DIGEST_LENGTH];
	CC_SHA256(CFDataGetBytePtr(d), (CC_LONG)CFDataGetLength(d), h);
	return CFDataCreate(NULL, h, sizeof h);
}
/* Apple: ConvertTrustedCTLogsArrayToDictionary: log_id (or the SHA-256 of the key) -> the log's dictionary */
static CFDictionaryRef ctLogsFromArray(CFArrayRef a) {
	CFMutableDictionaryRef r = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	for (CFIndex i = 0, n = a ? CFArrayGetCount(a) : 0; i < n; i++) {
		CFDictionaryRef log = CFArrayGetValueAtIndex(a, i);
		if (!log || CFGetTypeID(log) != CFDictionaryGetTypeID()) continue;
		CFDataRef id = CFDictionaryGetValue(log, CFSTR("log_id")), mine = NULL;
		if (!id || CFGetTypeID(id) != CFDataGetTypeID()) {
			CFDataRef key = CFDictionaryGetValue(log, CFSTR("key"));
			if (!key || CFGetTypeID(key) != CFDataGetTypeID()) continue;
			id = mine = sha256Of(key);
		}
		CFDictionarySetValue(r, id, log);
		if (mine) CFRelease(mine);
	}
	return r;
}
CFDictionaryRef SecOTAPKICreateTrustedCTLogsDictionaryFromArray(CFArrayRef a) { return ctLogsFromArray(a); }
/* Apple: InitializeTrustedCTLogs(filename): the asset's file when the supplementals asset is the newer one, else the bundle's */
static CFDictionaryRef loadCTLogs(const char *file) {
	CFPropertyListRef p = NULL;
	if (useSupplementals()) p = supplementalsPlist(file);
	if (!p || CFGetTypeID(p) != CFArrayGetTypeID()) { if (p) CFRelease(p); p = systemPlistFile(file); }
	CFDictionaryRef r = NULL;
	if (p && CFGetTypeID(p) == CFArrayGetTypeID()) r = ctLogsFromArray(p);
	if (p) CFRelease(p);
	return r;
}

/* -- the reference: one object, made when first asked (Apple: SecOTACreate); a CFDictionary carries it, only this file looks inside -- */
static SecOTAPKIRef current;
static CFDictionaryRef tlsLogs, nonTlsLogs;
static CFArrayRef appleCAs;
static dispatch_queue_t otaQueue;
static CFStringRef contentDigest;

extern void SecOTAPKIStartAssetUpdates(void);
static void make(void) {
	otaQueue = dispatch_queue_create("com.apple.security.OTAPKIQueue", NULL);
	CFMutableDictionaryRef d = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFPropertyListRef p;
	CFSetRef s;
	if ((p = systemPlist("Blocked"))) { if ((s = setFromPlist(p))) { CFDictionarySetValue(d, CFSTR("revoked"), s); CFRelease(s); } CFRelease(p); }
	if ((p = systemPlist("GrayListedKeys"))) { if ((s = setFromPlist(p))) { CFDictionarySetValue(d, CFSTR("distrusted"), s); CFRelease(s); } CFRelease(p); }
	if ((p = systemPlist("EVRoots"))) {
		if (CFGetTypeID(p) == CFDictionaryGetTypeID()) CFDictionarySetValue(d, CFSTR("ev"), p);
		CFRelease(p);
	}
	char path[1200];
	snprintf(path, sizeof path, "%s/CertificatePinning.plist", pearos_trust_resources());
	if (access(path, R_OK) == 0) {
		CFURLRef u = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)path, (CFIndex)strlen(path), false);
		CFDictionarySetValue(d, CFSTR("pinning"), u);
		CFRelease(u);
	}
	/* OTAPKICopyContentDigest: the SHA-256 of the anchor table (certsTable.data) */
	snprintf(path, sizeof path, "%s/certsTable.data", pearos_trust_resources());
	CFDataRef table = readFile(path);
	if (table) {
		CFDataRef h = sha256Of(table);
		const UInt8 *b = CFDataGetBytePtr(h);
		char hex[2 * CC_SHA256_DIGEST_LENGTH + 1];
		for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) snprintf(hex + 2 * i, 3, "%02x", b[i]);
		contentDigest = CFStringCreateWithCString(NULL, hex, kCFStringEncodingUTF8);
		CFRelease(h); CFRelease(table);
	}
	current = (SecOTAPKIRef)d;
	SecOTAPKIStartAssetUpdates();	/* the system trustd looks for a newer supplementals asset (asset.m) */
}
static dispatch_once_t once;
static SecOTAPKIRef ref(void) { dispatch_once(&once, ^{ make(); }); return current; }
static CFTypeRef field(SecOTAPKIRef r, const char *key) {
	CFStringRef k = CFStringCreateWithCString(NULL, key, kCFStringEncodingUTF8);
	CFTypeRef v = r ? CFDictionaryGetValue((CFDictionaryRef)r, k) : NULL;
	CFRelease(k);
	return v ? CFRetain(v) : NULL;
}

SecOTAPKIRef SecOTAPKICopyCurrentOTAPKIRef(void) { return (SecOTAPKIRef)CFRetain(ref()); }
CFSetRef SecOTAPKICopyRevokedListSet(SecOTAPKIRef r) { return field(r, "revoked"); }
CFSetRef SecOTAPKICopyDistrustedList(SecOTAPKIRef r) { return field(r, "distrusted"); }
CFURLRef SecOTAPKICopyPinningList(SecOTAPKIRef r) { return field(r, "pinning"); }
CFDictionaryRef SecOTAPKICopyEVPolicyToAnchorMapping(SecOTAPKIRef r) { return field(r, "ev"); }
/* Apple: SecOTAPKICopyAllowList reads Allowed.plist the first time */
CFDictionaryRef SecOTAPKICopyAllowList(SecOTAPKIRef r) {
	static CFDictionaryRef allow;
	static dispatch_once_t o;
	(void)r;
	dispatch_once(&o, ^{
		CFPropertyListRef p = systemPlist("Allowed");
		if (p && CFGetTypeID(p) == CFDictionaryGetTypeID()) allow = p; else if (p) CFRelease(p);
	});
	return allow ? CFRetain(allow) : NULL;
}
/* Apple: only three key IDs have an allow list ("temporary performance optimization") */
CFArrayRef SecOTAPKICopyAllowListForAuthKeyID(SecOTAPKIRef r, CFStringRef authKeyID) {
	static const char *ids[] = { "7C724B39C7C0DB62A54F9BAA183492A2CA838259", "65F231AD2AF7F7DD52960AC702C10EEFA6D53B11", "D2A716207CAFD9959EEB430A19F2E0B9740EA8C7" };
	bool has = false;
	for (int i = 0; i < 3 && authKeyID; i++) {
		CFStringRef s = CFStringCreateWithCString(NULL, ids[i], kCFStringEncodingUTF8);
		if (CFStringCompare(authKeyID, s, 0) == kCFCompareEqualTo) has = true;
		CFRelease(s);
	}
	if (!has || !r) return NULL;
	CFDictionaryRef al = SecOTAPKICopyAllowList(r);
	if (!al) return NULL;
	CFArrayRef a = CFDictionaryGetValue(al, authKeyID);
	if (a) CFRetain(a);
	CFRelease(al);
	return a;
}
/* the lists that the supplementals asset can replace: loaded again when the context file changed (a new asset was installed) */
static int listsGeneration = -1;
static CFArrayRef loadAppleCAs(void) {
	CFPropertyListRef p = useSupplementals() ? supplementalsPlist("AppleCertificateAuthorities.plist") : NULL;
	if (!p || CFGetTypeID(p) != CFArrayGetTypeID()) { if (p) CFRelease(p); p = systemPlistFile("AppleCertificateAuthorities.plist"); }
	if (p && CFGetTypeID(p) == CFArrayGetTypeID()) return p;
	if (p) CFRelease(p);
	return NULL;
}
static void refreshLists(void) {
	CFDictionaryRef c = copyContext();
	if (c) CFRelease(c);
	dispatch_sync(otaQueue, ^{
		if (listsGeneration == ctxGeneration) return;
		listsGeneration = ctxGeneration;
		if (tlsLogs) CFRelease(tlsLogs);
		if (nonTlsLogs) CFRelease(nonTlsLogs);
		if (appleCAs) CFRelease(appleCAs);
		tlsLogs = loadCTLogs("TrustedCTLogs.plist");
		nonTlsLogs = NULL;	/* JIT, as Apple */
		appleCAs = loadAppleCAs();
	});
}
CFDictionaryRef SecOTAPKICopyTrustedCTLogs(void) { ref(); refreshLists(); __block CFDictionaryRef r = NULL; dispatch_sync(otaQueue, ^{ if (tlsLogs) r = CFRetain(tlsLogs); }); return r; }
CFDictionaryRef SecOTAPKICopyNonTlsTrustedCTLogs(void) {
	ref(); refreshLists();
	__block CFDictionaryRef r = NULL;
	dispatch_sync(otaQueue, ^{ if (!nonTlsLogs) nonTlsLogs = loadCTLogs("TrustedCTLogs_nonTLS.plist"); if (nonTlsLogs) r = CFRetain(nonTlsLogs); });
	return r;
}
CFArrayRef SecOTAPKICopyAppleCertificateAuthorities(void) { ref(); refreshLists(); __block CFArrayRef r = NULL; dispatch_sync(otaQueue, ^{ if (appleCAs) r = CFRetain(appleCAs); }); return r; }

/* Apple: base64 of the log IDs, the keys of SecOTAPKICopyCurrentTrustedCTLogs */
static CFStringRef base64(CFDataRef d) {
	static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	const UInt8 *b = CFDataGetBytePtr(d);
	CFIndex n = CFDataGetLength(d);
	char *o = malloc((size_t)n * 4 / 3 + 8), *p = o;
	for (CFIndex i = 0; i < n; i += 3) {
		uint32_t v = (uint32_t)b[i] << 16 | (i + 1 < n ? (uint32_t)b[i + 1] << 8 : 0) | (i + 2 < n ? b[i + 2] : 0);
		*p++ = t[v >> 18 & 63]; *p++ = t[v >> 12 & 63]; *p++ = i + 1 < n ? t[v >> 6 & 63] : '='; *p++ = i + 2 < n ? t[v & 63] : '=';
	}
	*p = 0;
	CFStringRef s = CFStringCreateWithCString(NULL, o, kCFStringEncodingASCII);
	free(o);
	return s;
}
CFDictionaryRef SecOTAPKICopyCurrentTrustedCTLogs(CFErrorRef *error) {
	CFDictionaryRef logs = SecOTAPKICopyTrustedCTLogs();
	if (!logs) { SecError(errSecInternal, error, CFSTR("Could not get CT logs from the current OTAPKIRef")); return NULL; }
	CFMutableDictionaryRef r = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFIndex n = CFDictionaryGetCount(logs);
	const void **k = malloc((size_t)n * sizeof *k), **v = malloc((size_t)n * sizeof *v);
	CFDictionaryGetKeysAndValues(logs, k, v);
	for (CFIndex i = 0; i < n; i++) { CFStringRef s = base64(k[i]); CFDictionarySetValue(r, s, v[i]); CFRelease(s); }
	free(k); free(v);
	CFRelease(logs);
	return r;
}
CFDictionaryRef SecOTAPKICopyCTLogForKeyID(CFDataRef keyID, CFErrorRef *error) {
	(void)error;
	CFDictionaryRef tls = SecOTAPKICopyTrustedCTLogs(), non = SecOTAPKICopyNonTlsTrustedCTLogs(), r = NULL;
	if (tls && non) {	/* Apple needs both lists */
		r = CFDictionaryGetValue(tls, keyID);
		if (!r) r = CFDictionaryGetValue(non, keyID);
		if (r) CFRetain(r);
	}
	if (tls) CFRelease(tls);
	if (non) CFRelease(non);
	return r;
}

/* -- versions, check-in, kill switches -- */
uint64_t SecOTAPKIGetTrustStoreVersion(SecOTAPKIRef r) { (void)r; return systemVersion(kContentVersionKey); }
uint64_t SecOTAPKIGetAssetVersion(SecOTAPKIRef r) { (void)r; return supplementalsVersion(); }
uint64_t SecOTAPKIGetSystemTrustStoreVersion(CFErrorRef *e) {
	uint64_t v = systemVersion(kContentVersionKey);
	if (!v) SecError(errSecInternal, e, CFSTR("Unable to get the system trust store version"));
	return v;
}
uint64_t SecOTAPKIGetCurrentTrustStoreVersion(CFErrorRef *e) { (void)e; return systemVersion(kContentVersionKey); }
uint64_t SecOTATrustSupplementalsGetCurrentAssetVersion(CFErrorRef *e) { (void)e; return supplementalsVersion(); }
uint64_t SecOTASecExperimentGetCurrentAssetVersion(CFErrorRef *e) { (void)e; return 0; }
/* Apple: the version of a Certificates.bundle-like folder (the asset); path/AssetVersion.plist */
uint64_t SecOTAPKIGetAvailableTrustStoreVersion(CFStringRef path, CFErrorRef *e) {
	if (!path) { SecError(errSecInternal, e, CFSTR("Unable to get trust store version (empty path)")); return 0; }
	char p[1200], f[1300];
	CFStringGetCString(path, p, sizeof p, kCFStringEncodingUTF8);
	snprintf(f, sizeof f, "%s/AssetVersion.plist", p);
	CFPropertyListRef pl = readPlistAt(f);
	uint64_t v = versionFrom(pl, kContentVersionKey);
	if (pl) CFRelease(pl);
	return v;
}
/* Apple: the asset's own version string comes from the asset's Info.plist (MobileAssetProperties/AssetVersion): the system bundle has none */
CFStringRef SecOTAPKICopyCurrentTrustStoreAssetVersion(CFErrorRef *e) { (void)e; return NULL; }
CFStringRef SecOTAPKICopyCurrentTrustStoreContentDigest(CFErrorRef *e) { (void)e; ref(); return contentDigest ? CFRetain(contentDigest) : NULL; }
CFDateRef SecOTAPKICopyLastAssetCheckInDate(void) {
	CFDateRef r = NULL;
	CFPropertyListRef c = copyContext();
	if (c && CFGetTypeID(c) == CFDictionaryGetTypeID()) {
		CFDateRef d = CFDictionaryGetValue(c, kLastCheckInKey);
		if (d && CFGetTypeID(d) == CFDateGetTypeID()) r = CFRetain(d);
	}
	if (c) CFRelease(c);
	return r;
}
/* Apple: true when the last check-in is less than `seconds` old; false when there never was one */
bool SecOTAPKIAssetStalenessLessThanSeconds(CFTimeInterval seconds) {
	CFDateRef d = SecOTAPKICopyLastAssetCheckInDate();
	bool r = false;
	if (d) { CFTimeInterval age = CFAbsoluteTimeGetCurrent() - CFDateGetAbsoluteTime(d); r = (age < 0 ? -age : age) < seconds; CFRelease(d); }
	return r;
}
bool SecOTAPKIKillSwitchEnabled(CFStringRef key) {
	if (!key) return false;
	if (CFEqual(key, kOTAPKIKillSwitchCT) || CFEqual(key, kOTAPKIKillSwitchNonTLSCT)) return killSwitch(key);
	return false;
}
bool SecOTAPKIPathIsOnAuthAPFSVolume(CFStringRef path) { (void)path; return false; }	/* openat_authenticated_np: APFS only */

/* Apple: DeleteSupplementalsAssetFromDisk (only the system trustd deletes) and SecOTAPKIResetCurrentSupplementalsAssetVersion: back to the version of the system */
static void deleteSupplementalsFile(const char *file) {
	char path[1300];
	supplementalsPath(file, path, sizeof path);
	if (remove(path) == -1 && errno != ENOENT) secnotice("OTATrust", "failed to remove %s: %s", path, strerror(errno));
}
void SecOTAPKIDeleteOldSupplementalsAssetData(void) {	/* only the asset's files; the check-in time and version stay */
	if (!SecOTAPKIIsSystemTrustd()) return;
	deleteSupplementalsFile("TrustedCTLogs.plist");
	deleteSupplementalsFile("TrustedCTLogs_nonTLS.plist");
	deleteSupplementalsFile("AnalyticsSamplingRates.plist");
	deleteSupplementalsFile("AppleCertificateAuthorities.plist");
}
bool SecOTAPKIDeleteSupplementalsAssetFromDisk(void) {
	if (!SecOTAPKIIsSystemTrustd()) return false;
	SecOTAPKIDeleteOldSupplementalsAssetData();
	deleteSupplementalsFile("OTAPKIContext.plist");
	return true;
}
uint64_t SecOTAPKIResetCurrentSupplementalsAssetVersion(CFErrorRef *e) {
	(void)e;
	uint64_t sys = systemVersion(kSupplementalsVersionKey);
	SecOTAPKIDeleteSupplementalsAssetFromDisk();
	return sys;
}

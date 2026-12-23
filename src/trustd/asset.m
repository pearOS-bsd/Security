/*
 * The PKITrustSupplementals asset of trustd (Apple: the MobileAsset half of OTATrustUtilities.m: DownloadOTATrustV2Asset, QueryOTATrustV2Asset,
 * UpdateFromSupplementalsAsset, GetKillSwitchAttributes).  The asset carries the CT log lists, the Apple CA list, the analytics sampling rates and the pinning list;
 * it makes the system's list (Certificates.bundle) older than the installed one.  On the Mac, MobileAsset.framework asks mobileassetd, which reads the catalog of
 * https://mesu.apple.com/assets/macos/com_apple_MobileAsset_PKITrustSupplementals/com_apple_MobileAsset_PKITrustSupplementals.xml (a property list: Assets[] of
 * {_CompatibilityVersion, _ContentVersion, _Measurement (SHA-1 of the zip), __BaseURL, __RelativePath, ...}), downloads the zip and unpacks it (AssetData/*.plist,
 * Info.plist); trustd then installs the files into SupplementalsAssets and records version, last check-in and last request in OTAPKIContext.plist.
 * Here the same, without mobileassetd (the Mac's closed daemon): the catalog and the zip over https with the system's NSURLSession, the zip is checked against the
 * catalog's SHA-1 measurement, unpacked here.  Not done: the catalog's signature (Certificate + Signature of the manifest, "Asset Manifest Signing"): the way
 * MobileAsset verifies it was not decompiled; https (system trust) and the measurement protect the download.
 * The same files and the same keys of OTAPKIContext.plist as on the Mac VM (observed: MobileAssetContentVersion 1014, MobileAssetLastCheckIn,
 * MobileAssetLastRequest-com.apple.MobileAsset.PKITrustSupplementals, CTKillSwitch 0, MobileAssetCompatibilityVersion 2).
 * Derived from Apple's OTATrustUtilities.m (the MobileAsset half) (upstream/apple-Security/trust/trustd, APSL 2.0, Copyright (c) 2016-2019 Apple Inc.): behaviour, names and structure follow it.
 * Modified for pearOS (C or the system's NSURLSession instead of closed frameworks, no MobileAsset daemon): the changes are ours, BSD-2-Clause; the derived parts stay under the
 * Apple Public Source License 2.0 (http://www.opensource.apple.com/apsl/).
 * SPDX-License-Identifier: APSL-2.0 AND BSD-2-Clause
 */
#include "nsurlsession_decl.h"
#include <CoreFoundation/CoreFoundation.h>
#include <CommonCrypto/CommonDigest.h>
#include <notify.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>
#include "utilities/debugging.h"
#include "trust/trustd/OTATrustUtilities.h"
#include "trust/trustd/trustdFileLocations.h"
#include "trust/trustd/trustdVariants.h"

extern bool SecPinningDbUpdateFromPath(const char *dir, CFErrorRef *error);
extern void SecOTAPKIDeleteOldSupplementalsAssetData(void);

#define kCatalogURL @"https://mesu.apple.com/assets/macos/com_apple_MobileAsset_PKITrustSupplementals/com_apple_MobileAsset_PKITrustSupplementals.xml"
#define kCompatibilityVersion 2	/* OTATrustSupplementalsMobileAssetCompatibilityVersion */
#define kDefaultUpdatePeriod (60 * 60 * 12)
#define kMinimumUpdatePeriod (60 * 5)
#define kOnDiskNotification "com.apple.trustd.asset-updated"
#define kKillSwitchNotification "com.apple.trustd.kill-switch"
static NSString *const kContext = @"OTAPKIContext.plist";
static NSString *const kRequestKey = @"MobileAssetLastRequest-com.apple.MobileAsset.PKITrustSupplementals";
static NSString *const kFiles[] = { @"TrustedCTLogs.plist", @"TrustedCTLogs_nonTLS.plist", @"AnalyticsSamplingRates.plist", @"AppleCertificateAuthorities.plist" };

static NSString *supplementalsDir(void) {
	char p[1100] = "";
	CFURLRef u = SecCopyURLForFileInProtectedTrustdDirectory(CFSTR("SupplementalsAssets"));
	if (u) { CFURLGetFileSystemRepresentation(u, false, (UInt8 *)p, sizeof p); CFRelease(u); }
	if (!p[0]) return nil;
	mkdir(p, 0755);
	chmod(p, 0755);
	return [NSString stringWithUTF8String:p];
}

/* Apple: UpdateOTASupplementalsContextOnDisk(key, value): read-modify-write of OTAPKIContext.plist (system trustd only), world-readable */
static BOOL updateContext(NSString *key, id value) {
	if (!SecOTAPKIIsSystemTrustd() || !TrustdVariantAllowsFileWrite()) return NO;
	NSString *dir = supplementalsDir();
	if (!dir) return NO;
	NSString *file = [dir stringByAppendingPathComponent:kContext];
	NSMutableDictionary *c = [[NSDictionary dictionaryWithContentsOfFile:file] mutableCopy] ?: [NSMutableDictionary dictionary];
	c[key] = value;
	CFDataRef d = CFPropertyListCreateData(NULL, (__bridge CFDictionaryRef)c, kCFPropertyListXMLFormat_v1_0, 0, NULL);
	if (!d) return NO;
	NSString *tmp = [file stringByAppendingString:@".tmp"];
	BOOL ok = [(__bridge NSData *)d writeToFile:tmp atomically:NO] && chmod(tmp.fileSystemRepresentation, 0644) == 0 && rename(tmp.fileSystemRepresentation, file.fileSystemRepresentation) == 0;
	CFRelease(d);
	if (!ok) secerror("OTATrust: unable to write OTA Context to disk (%s)", strerror(errno));
	return ok;
}
/* Apple: UpdateOTASupplementalsContext(version): version + last check-in time */
static BOOL updateContextVersion(NSNumber *version) {
	return updateContext(@"MobileAssetContentVersion", version) && updateContext(@"MobileAssetLastCheckIn", [NSDate date]) && (notify_post("com.apple.trustd.asset-check-in"), YES);
}
/* Apple: GetKillSwitchAttributes */
static void applyKillSwitches(NSDictionary *attrs) {
	BOOL any = NO;
	for (NSString *k in @[ @"CTKillSwitch", @"CTKillSwitch_nonTLS" ]) {
		NSNumber *v = attrs[k];
		if ([v isKindOfClass:[NSNumber class]]) { updateContext(k, v); secnotice("OTATrust", "got kill switch %@ = %d", k, [v boolValue]); any = YES; }
	}
	if (any && SecOTAPKIIsSystemTrustd()) notify_post(kKillSwitchNotification);
}

/* the zip of the asset: central directory, stored and deflated entries, names reduced to the file name (no path from the archive is used) */
static uint32_t le32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }
static uint16_t le16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static NSDictionary<NSString *, NSData *> *unzip(NSData *zip) {
	const uint8_t *b = zip.bytes;
	size_t n = zip.length;
	if (n < 22) return nil;
	size_t e = n - 22;
	while (e > 0 && le32(b + e) != 0x06054b50) { if (n - e > 65557) return nil; e--; }
	if (le32(b + e) != 0x06054b50) return nil;
	unsigned count = le16(b + e + 10);
	size_t cd = le32(b + e + 16);
	NSMutableDictionary *out = [NSMutableDictionary dictionary];
	for (unsigned i = 0; i < count; i++) {
		if (cd + 46 > n || le32(b + cd) != 0x02014b50) return nil;
		unsigned method = le16(b + cd + 10), nameLen = le16(b + cd + 28), extraLen = le16(b + cd + 30), commentLen = le16(b + cd + 32);
		size_t csize = le32(b + cd + 20), usize = le32(b + cd + 24), lho = le32(b + cd + 42);
		if (cd + 46 + nameLen > n || lho + 30 > n || le32(b + lho) != 0x04034b50) return nil;
		NSString *name = [[NSString alloc] initWithBytes:b + cd + 46 length:nameLen encoding:NSUTF8StringEncoding];
		cd += 46 + nameLen + extraLen + commentLen;
		if (!name || [name hasSuffix:@"/"]) continue;
		size_t data = lho + 30 + le16(b + lho + 26) + le16(b + lho + 28);
		if (data + csize > n || usize > (16u << 20)) return nil;
		NSMutableData *u = [NSMutableData dataWithLength:usize];
		if (method == 0 && csize == usize) memcpy(u.mutableBytes, b + data, usize);
		else if (method == 8) {
			z_stream z; memset(&z, 0, sizeof z);
			z.next_in = (Bytef *)(b + data); z.avail_in = (uInt)csize; z.next_out = u.mutableBytes; z.avail_out = (uInt)usize;
			if (inflateInit2(&z, -MAX_WBITS) != Z_OK) return nil;
			int r = inflate(&z, Z_FINISH);
			inflateEnd(&z);
			if (r != Z_STREAM_END || z.total_out != usize) return nil;
		} else return nil;
		out[[name lastPathComponent]] = u;
	}
	return out;
}

/* one synchronous https GET through the system's NSURLSession (TLS 1.2 or later, the server's certificate is judged by this trustd) */
static NSData *fetch(NSURL *url, NSInteger *status, NSError **error) {
	NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
	cfg.HTTPAdditionalHeaders = @{ @"User-Agent" : @"com.apple.trustd/3.0", @"Accept" : @"*/*", @"Accept-Encoding" : @"gzip,deflate,br" };
	cfg.TLSMinimumSupportedProtocol = 8;
	cfg.HTTPCookieStorage = nil;
	cfg.URLCache = nil;
	cfg.timeoutIntervalForRequest = 30;
	cfg.timeoutIntervalForResource = 120;
	NSURLSession *s = [NSURLSession sessionWithConfiguration:cfg delegate:nil delegateQueue:nil];
	dispatch_semaphore_t done = dispatch_semaphore_create(0);
	__block NSData *result = nil;
	__block NSInteger st = 0;
	__block NSError *err = nil;
	[[s dataTaskWithURL:url completionHandler:^(NSData *data, NSURLResponse *resp, NSError *e) {
		st = [(NSHTTPURLResponse *)resp statusCode];
		err = e;
		if (!e && st == 200) result = data;
		dispatch_semaphore_signal(done);
	}] resume];
	dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 150 * NSEC_PER_SEC));
	[s finishTasksAndInvalidate];
	if (status) *status = st;
	if (error) *error = err;
	return result;
}

/* Apple: UpdateFromSupplementalsAsset: every list must parse, then the pinning list, then the files, then version and check-in last (after success) */
static BOOL install(NSDictionary<NSString *, NSData *> *files, NSNumber *version) {
	NSString *dir = supplementalsDir();
	if (!dir) return NO;
	for (int i = 0; i < 4; i++) {
		NSData *d = files[kFiles[i]];
		id pl = d ? [NSPropertyListSerialization propertyListWithData:d options:0 format:NULL error:NULL] : nil;
		if (![pl isKindOfClass:i == 2 ? [NSDictionary class] : [NSArray class]]) { secerror("OTATrust: unable to create %@ from asset file", kFiles[i]); return NO; }
	}
	/* the pinning list goes to the database (Apple: SecPinningDbUpdateFromURL) */
	NSString *stage = [dir stringByAppendingPathComponent:@".stage"];
	[[NSFileManager defaultManager] removeItemAtPath:stage error:NULL];
	mkdir(stage.fileSystemRepresentation, 0755);
	if (files[@"CertificatePinning.plist"]) {
		[files[@"CertificatePinning.plist"] writeToFile:[stage stringByAppendingPathComponent:@"CertificatePinning.plist"] atomically:NO];
		if (!SecPinningDbUpdateFromPath(stage.fileSystemRepresentation, NULL)) { secerror("OTATrust: pinning list of the asset was not installed"); [[NSFileManager defaultManager] removeItemAtPath:stage error:NULL]; return NO; }
	}
	[[NSFileManager defaultManager] removeItemAtPath:stage error:NULL];
	/* reset files, version and check-in so that a failed write is retried; the kill switches stay */
	SecOTAPKIDeleteOldSupplementalsAssetData();
	updateContext(@"MobileAssetContentVersion", @0);
	updateContext(@"MobileAssetLastCheckIn", [NSDate dateWithTimeIntervalSince1970:0]);
	for (int i = 0; i < 4; i++) {
		NSString *tmp = [dir stringByAppendingPathComponent:[kFiles[i] stringByAppendingString:@".tmp"]], *dst = [dir stringByAppendingPathComponent:kFiles[i]];
		if (![files[kFiles[i]] writeToFile:tmp atomically:NO] || chmod(tmp.fileSystemRepresentation, 0644) || rename(tmp.fileSystemRepresentation, dst.fileSystemRepresentation)) { secerror("OTATrust: failed to write %@", kFiles[i]); return NO; }
	}
	if (!updateContextVersion(version)) return NO;
	notify_post(kOnDiskNotification);	/* the other trustds read the files again */
	secnotice("OTATrust", "finished update to version %@ from the asset", version);
	return YES;
}

/* Apple: LastPendingRequestAllowsDownload and GetPeriodicUpdateDelta (preference PKITrustSupplementalsUpdatePeriod of com.apple.security, 5 min minimum, 12 h default) */
static uint64_t periodicDelta(void) {
	CFPropertyListRef v = CFPreferencesCopyValue(CFSTR("PKITrustSupplementalsUpdatePeriod"), CFSTR("com.apple.security"), kCFPreferencesAnyUser, kCFPreferencesAnyHost);
	int d = kDefaultUpdatePeriod;
	if (v && CFGetTypeID(v) == CFNumberGetTypeID()) { CFNumberGetValue(v, kCFNumberIntType, &d); if (d < kMinimumUpdatePeriod) d = kMinimumUpdatePeriod; }
	if (v) CFRelease(v);
	return (uint64_t)d;
}
static BOOL lastRequestAllowsDownload(void) {
	NSString *dir = supplementalsDir();
	NSDictionary *c = dir ? [NSDictionary dictionaryWithContentsOfFile:[dir stringByAppendingPathComponent:kContext]] : nil;
	NSDate *last = c[kRequestKey];
	if ([last isKindOfClass:[NSDate class]] && fabs([last timeIntervalSinceNow]) < periodicDelta()) return NO;
	return YES;
}

/* Apple: DownloadOTATrustV2Asset(receivedNotification, wait, type) for PKITrustSupplementals */
static BOOL downloadAsset(BOOL force, NSError **error) {
	if (!TrustdVariantAllowsMobileAsset() || !SecOTAPKIIsSystemTrustd()) return NO;
	if (!force && !lastRequestAllowsDownload()) { secnotice("OTATrust", "last MobileAsset request for PKITrustSupplementals too recent, skipping check."); return NO; }
	secnotice("OTATrust", "begin MobileAsset query for catalog PKITrustSupplementals");
	updateContext(kRequestKey, [NSDate date]);
	NSInteger status = 0;
	NSError *e = nil;
	NSData *cat = fetch([NSURL URLWithString:kCatalogURL], &status, &e);
	if (!cat) { secerror("OTATrust: failed to download catalog for PKITrustSupplementals: status %ld %@", (long)status, e); if (error) *error = e; return NO; }
	NSDictionary *catalog = [NSPropertyListSerialization propertyListWithData:cat options:0 format:NULL error:NULL];
	NSArray *assets = [catalog isKindOfClass:[NSDictionary class]] ? catalog[@"Assets"] : nil;
	if (![assets isKindOfClass:[NSArray class]]) { secerror("OTATrust: no results in the catalog of PKITrustSupplementals"); return NO; }
	BOOL installed = NO;
	for (NSDictionary *a in assets) {
		if (![a isKindOfClass:[NSDictionary class]]) continue;
		NSNumber *compat = a[@"_CompatibilityVersion"], *version = a[@"_ContentVersion"];
		if (![compat isKindOfClass:[NSNumber class]] || [compat unsignedIntegerValue] != kCompatibilityVersion || ![version isKindOfClass:[NSNumber class]]) {
			secnotice("OTATrust", "skipping asset because Compatibility Version doesn't match %@", compat);
			continue;
		}
		applyKillSwitches(a);
		if ([version unsignedLongLongValue] <= SecOTATrustSupplementalsGetCurrentAssetVersion(NULL)) {
			updateContextVersion(version);	/* "skipping asset because we already have _ContentVersion (or newer)": version and check-in are written */
			secnotice("OTATrust", "skipping asset because we already have _ContentVersion %@ (or newer)", version);
			continue;
		}
		NSString *base = a[@"__BaseURL"], *rel = a[@"__RelativePath"];
		NSData *want = a[@"_Measurement"];
		if (![base isKindOfClass:[NSString class]] || ![rel isKindOfClass:[NSString class]] || ![want isKindOfClass:[NSData class]] || ![a[@"_MeasurementAlgorithm"] isEqual:@"SHA-1"]) continue;
		secnotice("OTATrust", "begin download of OTATrust asset %@", version);
		NSData *zip = fetch([NSURL URLWithString:[base stringByAppendingString:rel]], &status, &e);
		if (!zip) { secerror("OTATrust: failed to download asset: status %ld %@", (long)status, e); if (error) *error = e; continue; }
		uint8_t h[CC_SHA1_DIGEST_LENGTH];
		CC_SHA1(zip.bytes, (CC_LONG)zip.length, h);
		if (![want isEqualToData:[NSData dataWithBytes:h length:sizeof h]]) { secerror("OTATrust: the measurement of the downloaded asset does not match the catalog"); continue; }
		NSDictionary *files = unzip(zip), *assetData = nil;
		NSMutableDictionary *byName = [NSMutableDictionary dictionary];
		for (NSString *n in files) byName[n] = files[n];
		assetData = byName;
		if (install(assetData, version)) installed = YES;
	}
	return installed;
}

uint64_t SecOTAPKISignalNewSupplementalsAsset(CFErrorRef *error) {
	@autoreleasepool {
		NSError *e = nil;
		if (!SecOTAPKIIsSystemTrustd()) {
			if (error) *error = CFErrorCreate(NULL, kCFErrorDomainOSStatus, -4 /* errSecUnimplemented: not the system trustd */, NULL);
		} else if (!downloadAsset(YES, &e) && e && error) *error = (CFErrorRef)CFBridgingRetain(e);
		return SecOTATrustSupplementalsGetCurrentAssetVersion(NULL);
	}
}

/* Apple: InitializeOTATrustSupplementalsAsset (the system trustd asks once at start) and TriggerPeriodicOTAAssetV2Checks (every `delta` seconds, from a background queue) */
void SecOTAPKIStartAssetUpdates(void) {
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		if (!SecOTAPKIIsSystemTrustd() || !TrustdVariantAllowsMobileAsset()) return;
		dispatch_queue_t q = dispatch_queue_create("com.apple.security.OTAPKIBackgroundQueue", DISPATCH_QUEUE_SERIAL);
		dispatch_async(q, ^{ @autoreleasepool { secnotice("OTATrust", "Initial check with MobileAsset for newer PKITrustSupplementals asset"); (void)downloadAsset(NO, NULL); } });
		dispatch_source_t t = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, q);
		uint64_t delta = periodicDelta();
		dispatch_source_set_timer(t, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delta * NSEC_PER_SEC)), delta * NSEC_PER_SEC, 60 * NSEC_PER_SEC);
		dispatch_source_set_event_handler(t, ^{ @autoreleasepool { (void)downloadAsset(NO, NULL); } });
		dispatch_resume(t);
	});
}

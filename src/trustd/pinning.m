/*
 * The pinning rules database of trustd (Apple: SecPinningDb.m): /private/var/protected/trustd/pinningrules.sqlite3, filled by the system trustd from the pinning
 * list of the trust store (Certificates.bundle Resources/CertificatePinning.plist: an array, element 0 = the version, then {policyName, domains [{suffix,
 * labelRegex}], rules [...], transparentConnection}) and read by every trustd.  Same file name, schema (user_version 3: tables admin and rules, indexes idomain
 * and ipolicy), content version rule (replace all rules when the list is newer) and queries (by policy name, then by host name: the suffix after the first
 * label selects rows, the first label is matched with the row's labelRegex, an ICU regular expression, case-insensitive) as Apple's.  Checked against the
 * Mac's database of macOS 26.7.2 (user_version 3, version 131, 133 rules; evidence in tests/e2e/evidence/pinning-macos-26.7.2.txt).
 * Not ported: the in-memory regex cache (speed only), the internal-release switch AppleServerAuthenticationNoPinning (never active on a release build),
 * the update from an over-the-air asset (SecPinningDbUpdateFromURL, asset.c would call it).
 * Absent (no Apple data in the image): no list, no database rows: no host is pinned.
 * Derived from Apple's SecPinningDb.m (upstream/apple-Security/trust/trustd, APSL 2.0, Copyright (c) 2016-2019 Apple Inc.): behaviour, names and structure follow it.
 * Modified for pearOS (C or the system's NSURLSession instead of closed frameworks, no MobileAsset daemon): the changes are ours, BSD-2-Clause; the derived parts stay under the
 * Apple Public Source License 2.0 (http://www.opensource.apple.com/apsl/).
 * SPDX-License-Identifier: APSL-2.0 AND BSD-2-Clause
 */
#include <Foundation/Foundation.h>
#include <sqlite3.h>
#include <sys/stat.h>
#include "utilities/debugging.h"
#include "utilities/SecCFWrappers.h"
#include "trust/trustd/SecPinningDb.h"
#include "trust/trustd/OTATrustUtilities.h"
#include "trust/trustd/trustdFileLocations.h"
#include "trust/trustd/trustdVariants.h"

@interface NSRegularExpression : NSObject
+ (NSRegularExpression *)regularExpressionWithPattern:(NSString *)pattern options:(NSUInteger)options error:(NSError **)error;
- (NSUInteger)numberOfMatchesInString:(NSString *)string options:(NSUInteger)options range:(NSRange)range;
@end
#define kRegexCaseInsensitive 1

#define kSchemaVersion 3
const CFStringRef kSecPinningDbKeyHostname = CFSTR("PinningHostname");
const CFStringRef kSecPinningDbKeyPolicyName = CFSTR("PinningPolicyName");
const CFStringRef kSecPinningDbKeyRules = CFSTR("PinningRules");
const CFStringRef kSecPinningDbKeyTransparentConnection = CFSTR("PinningTransparentConnection");

static sqlite3 *db;
static dispatch_queue_t queue;

static int64_t contentVersion(sqlite3 *d) {	/* SELECT ival FROM admin WHERE key='version' */
	sqlite3_stmt *s;
	int64_t v = -1;
	if (sqlite3_prepare_v2(d, "SELECT ival FROM admin WHERE key='version'", -1, &s, NULL) == SQLITE_OK) {
		if (sqlite3_step(s) == SQLITE_ROW) v = sqlite3_column_int64(s, 0);
		sqlite3_finalize(s);
	}
	return v;
}
static int schemaVersion(sqlite3 *d) {
	sqlite3_stmt *s;
	int v = 0;
	if (sqlite3_prepare_v2(d, "PRAGMA user_version", -1, &s, NULL) == SQLITE_OK) {
		if (sqlite3_step(s) == SQLITE_ROW) v = sqlite3_column_int(s, 0);
		sqlite3_finalize(s);
	}
	return v;
}

/* populateDbFromBundle: skip element 0, one row per (policy, domain) */
static bool populate(sqlite3 *d, NSArray *list) {
	bool ok = true;
	sqlite3_stmt *ins;
	if (sqlite3_prepare_v2(d, "INSERT OR REPLACE INTO rules (policyName,domainSuffix,labelRegex,policies,transparentConnection) VALUES (?,?,?,?,?) ", -1, &ins, NULL) != SQLITE_OK) return false;
	for (NSUInteger i = 1; i < [list count]; i++) {
		NSDictionary *rule = list[i];
		if (![rule isKindOfClass:[NSDictionary class]]) { secerror("SecPinningDb: rule entry in pinning plist is wrong class"); ok = false; continue; }
		NSString *name = rule[@"policyName"];
		NSArray *domains = rule[@"domains"], *policies = rule[@"rules"];
		NSNumber *tc = rule[@"transparentConnection"] ?: @0;
		if (!name || !domains || !policies) { secerror("SecPinningDb: failed to get required fields from rule entry %lu", (unsigned long)i); ok = false; continue; }
		CFDataRef xml = CFPropertyListCreateData(NULL, (__bridge CFArrayRef)policies, kCFPropertyListXMLFormat_v1_0, 0, NULL);
		if (!xml) { secerror("SecPinningDb: failed to serialize policies"); ok = false; continue; }
		for (NSDictionary *dom in domains) {
			NSString *suffix = [dom isKindOfClass:[NSDictionary class]] ? dom[@"suffix"] : nil, *regex = [dom isKindOfClass:[NSDictionary class]] ? dom[@"labelRegex"] : nil;
			if (!suffix || !regex) { secerror("SecPinningDb: failed to get required fields for a domain of %@", name); ok = false; continue; }
			sqlite3_reset(ins);
			sqlite3_bind_text(ins, 1, [name UTF8String], -1, SQLITE_TRANSIENT);
			sqlite3_bind_text(ins, 2, [suffix UTF8String], -1, SQLITE_TRANSIENT);
			sqlite3_bind_text(ins, 3, [regex UTF8String], -1, SQLITE_TRANSIENT);
			sqlite3_bind_blob(ins, 4, CFDataGetBytePtr(xml), (int)CFDataGetLength(xml), SQLITE_TRANSIENT);
			sqlite3_bind_int(ins, 5, [tc intValue]);
			if (sqlite3_step(ins) != SQLITE_DONE) { secerror("SecPinningDb: failed to insert rule %@: %s", name, sqlite3_errmsg(d)); ok = false; }
		}
		CFRelease(xml);
	}
	sqlite3_finalize(ins);
	return ok;
}

/* updateDb: one exclusive transaction: tables (schema), then remove the old rules, insert the new, set the version */
static bool updateDb(sqlite3 *d, NSArray *list, bool schema, bool content) {
	char *err = NULL;
	if (sqlite3_exec(d, "BEGIN EXCLUSIVE", NULL, NULL, &err) != SQLITE_OK) { sqlite3_free(err); return false; }
	bool ok = true;
	if (schema) {
		int oldSchema = schemaVersion(d);
		ok &= sqlite3_exec(d, "CREATE TABLE IF NOT EXISTS admin(key TEXT PRIMARY KEY NOT NULL,ival INTEGER NOT NULL,value BLOB);", NULL, NULL, NULL) == SQLITE_OK;
		ok &= sqlite3_exec(d, "CREATE TABLE IF NOT EXISTS rules(policyName TEXT NOT NULL,domainSuffix TEXT NOT NULL,labelRegex TEXT NOT NULL,policies BLOB NOT NULL,"
		                      "transparentConnection INTEGER,UNIQUE(policyName, domainSuffix, labelRegex));", NULL, NULL, NULL) == SQLITE_OK;
		ok &= sqlite3_exec(d, "CREATE INDEX IF NOT EXISTS idomain ON rules(domainSuffix);", NULL, NULL, NULL) == SQLITE_OK;
		ok &= sqlite3_exec(d, "CREATE INDEX IF NOT EXISTS ipolicy ON rules(policyName);", NULL, NULL, NULL) == SQLITE_OK;
		if (oldSchema > 0 && oldSchema < 3) ok &= sqlite3_exec(d, "ALTER TABLE rules ADD COLUMN transparentConnection INTEGER", NULL, NULL, NULL) == SQLITE_OK;
		ok &= sqlite3_exec(d, "PRAGMA user_version = 3", NULL, NULL, NULL) == SQLITE_OK;
	}
	if (content) {
		ok &= sqlite3_exec(d, "DELETE FROM rules;", NULL, NULL, NULL) == SQLITE_OK;
		ok &= populate(d, list);
		sqlite3_stmt *s;
		if (sqlite3_prepare_v2(d, "INSERT OR REPLACE INTO admin (key,ival,value) VALUES (?,?,?)", -1, &s, NULL) == SQLITE_OK) {
			sqlite3_bind_text(s, 1, "version", -1, SQLITE_STATIC);
			sqlite3_bind_int64(s, 2, [list[0] longLongValue]);
			ok &= sqlite3_step(s) == SQLITE_DONE;
			sqlite3_finalize(s);
		} else ok = false;
	}
	sqlite3_exec(d, ok ? "COMMIT" : "ROLLBACK", NULL, NULL, NULL);
	return ok;
}

static NSArray *systemPinningList(void) {
	SecOTAPKIRef ota = SecOTAPKICopyCurrentOTAPKIRef();
	if (!ota) return nil;
	CFURLRef u = SecOTAPKICopyPinningList(ota);
	CFReleaseNull(ota);
	if (!u) { secerror("SecPinningDb: failed to get pinning plist URL"); return nil; }
	NSArray *list = [NSArray arrayWithContentsOfURL:(__bridge NSURL *)u];
	CFRelease(u);
	if (!list) secerror("SecPinningDb: failed to read pinning plist from bundle");
	return list;
}

/* createAtPath: open (the system trustd creates and updates, the others only read) */
static void openDb(void) {
	char path[1100] = "";
	CFURLRef u = SecCopyURLForFileInProtectedTrustdDirectory(CFSTR("pinningrules.sqlite3"));
	if (u) { CFURLGetFileSystemRepresentation(u, false, (UInt8 *)path, sizeof path); CFRelease(u); }
	bool rw = SecOTAPKIIsSystemTrustd();
	if (!path[0]) return;
	if (sqlite3_open_v2(path, &db, rw ? SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE : SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
		secnotice("pinningDb", "cannot open %s: %s", path, db ? sqlite3_errmsg(db) : "?");
		if (db) { sqlite3_close(db); db = NULL; }
		return;
	}
	sqlite3_busy_timeout(db, 5000);
	if (!rw) return;
	chmod(path, 0644);	/* the system trustd writes, all others read */
	sqlite3_exec(db, "PRAGMA journal_mode=WAL", NULL, NULL, NULL);
	NSArray *list = systemPinningList();
	if (!list) {
		/* no list in the system's trust store (no Apple data in the image): the tables are made all the same, empty, so that the list of the supplementals asset
		 * (asset.m, SecPinningDbUpdateFromPath) can fill them; Apple's trustd always has the bundle's list and does not need this */
		if (schemaVersion(db) != kSchemaVersion && !updateDb(db, nil, true, false)) secerror("SecPinningDb: cannot make the tables: %s", sqlite3_errmsg(db));
		return;
	}
	if (![list count] || ![list[0] isKindOfClass:[NSNumber class]]) { secerror("SecPinningDb: pinning plist in wrong format"); return; }
	int64_t dbVersion = contentVersion(db);
	bool content = dbVersion < 0 || [list[0] longLongValue] > dbVersion;
	bool schema = schemaVersion(db) != kSchemaVersion;
	if (schema) content = true;
	if (content) secnotice("pinningDb", "Updating pinning database content from version %lld to version %@", (long long)dbVersion, list[0]);
	if (content || schema) {
		if (!updateDb(db, list, schema, content)) secerror("SecPinningDb: update failed: %s", sqlite3_errmsg(db));
		(void)SecOTAPKIResetCurrentSupplementalsAssetVersion(NULL);	/* the DB now matches the list of the system */
	}
}

void SecPinningDbInitialize(void) {
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		if (!TrustdVariantAllowsFileWrite()) return;
		queue = dispatch_queue_create("Pinning DB Queue", DISPATCH_QUEUE_SERIAL);
		dispatch_sync(queue, ^{ @autoreleasepool { openDb(); } });
		if (db) secinfo("pinningDb", "Database Schema: %d Content: %lld", schemaVersion(db), (long long)contentVersion(db));
	});
}

static NSDictionary *queryForPolicyName(NSString *policyName) {
	if ([policyName isEqualToString:@"sslServer"] || !policyName || !db) return nil;	/* "sslServer" is not a pinning policy */
	__block NSMutableArray *rules = [NSMutableArray array];
	__block bool tc = false;
	sqlite3_stmt *s;
	if (sqlite3_prepare_v2(db, "SELECT DISTINCT policies,transparentConnection FROM rules WHERE policyName=?", -1, &s, NULL) != SQLITE_OK) return nil;
	sqlite3_bind_text(s, 1, [policyName UTF8String], -1, SQLITE_TRANSIENT);
	while (sqlite3_step(s) == SQLITE_ROW) {
		if (sqlite3_column_bytes(s, 0) <= 0) continue;
		CFDataRef xml = CFDataCreate(NULL, sqlite3_column_blob(s, 0), sqlite3_column_bytes(s, 0));
		CFPropertyListRef pl = CFPropertyListCreateWithData(NULL, xml, kCFPropertyListImmutable, NULL, NULL);
		CFRelease(xml);
		if (pl && CFGetTypeID(pl) == CFArrayGetTypeID()) { [rules addObjectsFromArray:(__bridge NSArray *)pl]; tc = sqlite3_column_int(s, 1) > 0; }
		if (pl) CFRelease(pl);
	}
	sqlite3_finalize(s);
	if (![rules count]) return nil;
	return @{ (__bridge NSString *)kSecPinningDbKeyRules : rules, (__bridge NSString *)kSecPinningDbKeyPolicyName : policyName, (__bridge NSString *)kSecPinningDbKeyTransparentConnection : @(tc) };
}

static NSDictionary *queryForDomain(NSString *domain) {
	if (!domain || !db) return nil;
	NSRange dot = [domain rangeOfString:@"."];
	if (dot.location == NSNotFound) return nil;	/* probably not a legitimate domain name */
	NSString *firstLabel = [domain substringToIndex:dot.location], *suffix = [domain substringFromIndex:dot.location + 1];
	if ([suffix hasSuffix:@"."]) suffix = [suffix substringToIndex:[suffix length] - 1];
	NSMutableArray *rules = [NSMutableArray array];
	NSString *name = nil;
	bool tc = false;
	sqlite3_stmt *s;
	if (sqlite3_prepare_v2(db, "SELECT DISTINCT labelRegex,policyName,policies,transparentConnection FROM rules WHERE domainSuffix=?", -1, &s, NULL) != SQLITE_OK) return nil;
	sqlite3_bind_text(s, 1, [suffix UTF8String], -1, SQLITE_TRANSIENT);
	while (sqlite3_step(s) == SQLITE_ROW) {
		@autoreleasepool {
			const unsigned char *rx = sqlite3_column_text(s, 0), *pn = sqlite3_column_text(s, 1);
			if (!rx || !pn || sqlite3_column_bytes(s, 2) <= 0) continue;
			NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:[NSString stringWithUTF8String:(const char *)rx] options:kRegexCaseInsensitive error:nil];
			if (!re || [re numberOfMatchesInString:firstLabel options:0 range:NSMakeRange(0, [firstLabel length])] == 0) continue;
			CFDataRef xml = CFDataCreate(NULL, sqlite3_column_blob(s, 2), sqlite3_column_bytes(s, 2));
			CFPropertyListRef pl = CFPropertyListCreateWithData(NULL, xml, kCFPropertyListImmutable, NULL, NULL);
			CFRelease(xml);
			if (pl && CFGetTypeID(pl) == CFArrayGetTypeID()) {
				[rules addObjectsFromArray:(__bridge NSArray *)pl];	/* assumes one rule per suffix/label pair, as Apple */
				name = [NSString stringWithUTF8String:(const char *)pn];
				tc = sqlite3_column_int(s, 3) > 0;
			}
			if (pl) CFRelease(pl);
		}
	}
	sqlite3_finalize(s);
	if (![rules count]) return nil;
	return @{ (__bridge NSString *)kSecPinningDbKeyRules : rules, (__bridge NSString *)kSecPinningDbKeyPolicyName : name, (__bridge NSString *)kSecPinningDbKeyTransparentConnection : @(tc) };
}

CFDictionaryRef SecPinningDbCopyMatching(CFDictionaryRef query) {
	@autoreleasepool {
		SecPinningDbInitialize();
		__block NSDictionary *r = nil;
		NSDictionary *q = (__bridge NSDictionary *)query;
		if (!queue) return NULL;
		dispatch_sync(queue, ^{
			/* prefer rules queried by policy name, then by host name */
			r = queryForPolicyName(q[(__bridge NSString *)kSecPinningDbKeyPolicyName]);
			if (!r) r = queryForDomain(q[(__bridge NSString *)kSecPinningDbKeyHostname]);
		});
		return r ? CFBridgingRetain(r) : NULL;
	}
}

/* Apple: SecPinningDbUpdateFromURL(url): the asset's CertificatePinning.plist replaces the rules when its version is newer than the database's */
bool SecPinningDbUpdateFromPath(const char *dir, CFErrorRef *error) {
	@autoreleasepool {
		SecPinningDbInitialize();
		if (!queue || !db || !dir) return false;
		NSArray *list = [NSArray arrayWithContentsOfFile:[NSString stringWithFormat:@"%s/CertificatePinning.plist", dir]];
		if (!list || ![list count] || ![list[0] isKindOfClass:[NSNumber class]]) { secerror("SecPinningDb: unable to create pinning list from asset file in %s", dir); return false; }
		__block bool ok = true;
		dispatch_sync(queue, ^{
			int64_t cur = contentVersion(db);
			if (cur >= 0 && [list[0] longLongValue] <= cur) { secinfo("pinningDb", "Pinning database should not update from version %lld to version %@", (long long)cur, list[0]); return; }
			secnotice("pinningDb", "Pinning database should update from version %lld to version %@", (long long)cur, list[0]);
			ok = updateDb(db, list, false, true);
		});
		(void)error;
		return ok;
	}
}

CFNumberRef SecPinningDbCopyContentVersion(void) {
	SecPinningDbInitialize();
	__block int64_t v = 0;
	if (queue) dispatch_sync(queue, ^{ if (db && contentVersion(db) > 0) v = contentVersion(db); });
	return CFNumberCreate(NULL, kCFNumberSInt64Type, &v);
}

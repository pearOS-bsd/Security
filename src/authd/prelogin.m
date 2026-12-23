/*
 * Copyright (c) pearOS contributors.  BSD-2-Clause.
 *
 * The part of Apple's PreloginUserDb.m (upstream/apple-Security/OSX/authd, APSL 2.0) that authd needs on pearOS.  Modified for pearOS: Apple's file reads the FileVault
 * pre-login database of the APFS Preboot volume (DiskManagement, APFS, DiskArbitration, AppleKeyStore filevault); pearOS has no APFS volumes and no FileVault, so the
 * database cannot be loaded.  The four entry points of PreloginUserDb.h keep their signatures; the three small helpers (dateFromUnixTimestamp, readDatabasePlist,
 * pssoEnabled) are Apple's, unchanged.  No Preboot volume = no "database reset wanted" marker (/var/db/.authdbreset of the Preboot volume), so no reset is requested.
 */
#import <Foundation/Foundation.h>
#import <Security/Authorization.h>
#import "PreloginUserDb.h"
#import "debugging.h"

AUTHD_DEFINE_LOG

OSStatus preloginudb_copy_userdb(const char *uuid, UInt32 flags, Boolean includeKeys, CFArrayRef *output)
{
    if (!output) {
        return errAuthorizationBadAddress;
    }
    os_log_error(AUTHD_LOG, "Unable to read db");
    return errAuthorizationInternal;
}

OSStatus prelogin_copy_pref_value(const char *uuid, const char *user, const char *domain, const char *item, CFTypeRef *output)
{
    if (!output || !uuid) {
        return errAuthorizationBadAddress;
    }
    os_log_error(AUTHD_LOG, "Unable to read db");
    return errAuthorizationInternal;
}

OSStatus prelogin_smartcardonly_override(const char *uuid, unsigned char operation, Boolean *status)
{
    if (!uuid) {
        os_log_error(AUTHD_LOG, "No volume UUID provided");
        return errSecParam;
    }
    os_log_error(AUTHD_LOG, "Unable to read db");
    return errAuthorizationInternal;
}

Boolean prelogin_reset_db_wanted(void)
{
    return false;
}

Boolean pssoEnabled()
{
    return NO;	/* Apple asks PlatformSSOCore (POCoreConfigurationUtil), a framework pearOS does not have */
}

CFDateRef dateFromUnixTimestamp(__darwin_time_t seconds)
{
    return CFBridgingRetain([NSDate dateWithTimeIntervalSince1970:seconds]);
}

CFDictionaryRef readDatabasePlist(CFStringRef path, CFErrorRef *error)
{
    NSError *nsErr;
    id url = (__bridge id)(path);
    NSDictionary *dict = [NSDictionary dictionaryWithContentsOfURL:url error:&nsErr];
    if (error) {
        *error = (__bridge_retained CFErrorRef)(nsErr);
    }
    return CFBridgingRetain(dict);
}

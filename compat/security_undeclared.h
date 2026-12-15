/* Calls that Apple's sources take from headers that are not published (libDER of today, feature flags, telemetry).  The definitions that
 * trustd needs are in src/trustd.  SPDX-License-Identifier: BSD-2-Clause */
#pragma once
#include <libDER/libDER.h>
#include <libDER/DER_Decode.h>
typedef DERReturn (^DERDecodeBlock)(DERDecodedInfo *content, bool *stop);
DERReturn DERDecodeSequenceWithBlock(const DERItem *der, DERDecodeBlock block);
DERReturn DERDecodeSequenceContentWithBlock(const DERItem *content, DERDecodeBlock block);
DERReturn DERParseSequenceContentToObject(const DERItem *content, DERShort numItems, const DERItemSpec *itemSpecs, void *dest, DERSize sizeToZero, DERSize destSize);
bool DEROidCompare(const DERItem *oid1, const DERItem *oid2);
bool _SecTrustQWACValidationEnabled(void);
bool _SecTrustRemoveOldSystemAnchorSource(void);
bool _SecTrustRemoveOldAppleAnchorSource(void);
bool _SecTrustUseCRLite(void);
bool _SecTrustUseCRLiteEnforcement(void);
bool _SecTrustEarlyAnchorExpirationEnabled(void);
bool _SecDebVerboseDatabaseLoggingIsEnabled(void);
void TrustdHealthAnalyticsLogErrorCodeForDatabase(int database, int operation, int errorType, int64_t code);
void TrustdHealthAnalyticsLogErrorCode(int event, int errorType, OSStatus code);
void TrustdHealthAnalyticsLogEvaluationCompleted(void);
void TrustdHealthAnalyticsLogSuccess(int event);
#include <libDER/DER_Encode.h>
DERReturn DERLengthOfEncodedSequenceFromObject(DERTag tag, const void *src, DERSize srcSize, DERShort numItems, const DERItemSpec *specs, DERSize *length);
DERReturn DEREncodeSequenceFromObject(DERTag tag, const void *src, DERSize srcSize, DERShort numItems, const DERItemSpec *specs, DERByte *out, DERSize outSize, DERSize *length);
/* secd */
bool _SecSystemKeychainAlwaysIsEnabled(void);
#ifndef kCFNotificationDeliverImmediately
#define kCFNotificationDeliverImmediately (1UL << 0)
#define kCFNotificationPostToAllSessions (1UL << 1)
#endif
void CFNotificationCenterPostNotificationWithOptions(CFNotificationCenterRef center, CFNotificationName name, const void *object, CFDictionaryRef userInfo, CFOptionFlags options);
#ifndef nullptr
#define nullptr ((void *)0)
#endif

/* The part of LocalAuthentication.framework (from the shared cache at run time) that Security's SecItem.m uses.  The LAError codes are the public
 * ones of LAError.h; the three private option numbers are the ones the Mac's Security.framework puts into the ACL request (SecItemAuthDoQuery of
 * macOS 26.7.2 disassembled, docs development/SECURITY-FRAMEWORK.md). */
#pragma once
#import <Foundation/Foundation.h>
#include <Security/SecAccessControl.h>
typedef NS_ENUM(NSInteger, LAError) {
	LAErrorAuthenticationFailed = -1, LAErrorUserCancel = -2, LAErrorUserFallback = -3, LAErrorSystemCancel = -4, LAErrorPasscodeNotSet = -5,
	LAErrorBiometryNotAvailable = -6, LAErrorBiometryNotEnrolled = -7, LAErrorBiometryLockout = -8, LAErrorAppCancel = -9,
	LAErrorInvalidContext = -10, LAErrorNotInteractive = -1004, LAErrorParameter = -1001,
};
typedef NS_ENUM(NSInteger, LACredentialType) { LACredentialTypeApplicationPassword = 0, LACredentialTypeSmartCardPIN = -3 };	// -3: what the Mac passes in shouldRetryOperationForRegisteredSmartcard:
#define kLAOptionAuthenticationReason	2
#define kLAOptionNotInteractive		1000
#define kLAOptionCallerName		1021
@interface LAContext : NSObject
- (instancetype)initWithExternalizedContext:(NSData *)externalizedContext;
@property (nonatomic, readonly) NSData *externalizedContext;
- (BOOL)isCredentialSet:(LACredentialType)type;
- (NSDictionary *)evaluateAccessControl:(SecAccessControlRef)accessControl aksOperation:(CFTypeRef)operation options:(NSDictionary *)options error:(NSError **)error;
@property (nonatomic, copy) NSString *localizedReason;
@property (nonatomic, copy) NSNumber *optionCallerName;
@property (nonatomic, copy) NSNumber *optionNotInteractive;
@end

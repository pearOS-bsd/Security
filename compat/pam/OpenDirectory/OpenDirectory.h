/* SPDX-License-Identifier: BSD-2-Clause.  Ours: what pam_opendirectory (upstream/apple-pam_modules) needs from OpenDirectory.framework.
 * The functions and constants are the framework's (bound at run time); the numbers are those of the public headers of the macOS 26 SDK. */
#pragma once
#include <CoreFoundation/CoreFoundation.h>
#include <stdbool.h>
#include <stdint.h>

#ifdef __OBJC__
#include <objc/objc.h>
typedef unsigned long NSUInteger;
typedef long NSInteger;
#import <objc/NSObject.h>
@interface NSNumber : NSObject
+ (NSNumber *)numberWithInt:(int)v;
- (long)longValue;
@end
@interface NSString : NSObject
+ (instancetype)stringWithUTF8String:(const char *)s;
- (NSUInteger)length;
- (const char *)UTF8String;
- (id)componentsSeparatedByString:(NSString *)sep;
@end
@interface NSArray<__covariant T> : NSObject
+ (instancetype)arrayWithObjects:(const T [])o count:(NSUInteger)n;
- (BOOL)containsObject:(T)o;
@end
@interface NSDictionary<__covariant K, __covariant V> : NSObject
+ (instancetype)dictionaryWithObjects:(const V [])o forKeys:(const K [])k count:(NSUInteger)n;
- (V)objectForKeyedSubscript:(K)k;
@end
@interface NSError : NSObject
- (NSDictionary *)userInfo;
- (NSString *)description;
@end
#endif

typedef struct __ODSession *ODSessionRef;
typedef struct __ODNode *ODNodeRef;
typedef struct __ODRecord *ODRecordRef;
typedef uint32_t ODNodeType;
extern ODSessionRef kODSessionDefault;
extern CFStringRef kODRecordTypeUsers;
extern CFStringRef kODAttributeTypeAuthenticationAuthority, kODAttributeTypeHomeDirectory, kODAttributeTypeNFSHomeDirectory, kODAttributeTypeUserShell, kODAttributeTypeUniqueID;
#ifdef __OBJC__
extern NSString *kODBackOffSeconds;
#endif
extern ODNodeRef ODNodeCreateWithNodeType(CFAllocatorRef, ODSessionRef, ODNodeType, CFErrorRef *);
extern CFArrayRef ODNodeCopyUnreachableSubnodeNames(ODNodeRef, CFErrorRef *);
extern ODRecordRef ODNodeCopyRecord(ODNodeRef, CFStringRef, CFStringRef, CFTypeRef, CFErrorRef *);
extern CFArrayRef ODRecordCopyValues(ODRecordRef, CFStringRef, CFErrorRef *);
extern bool ODRecordVerifyPassword(ODRecordRef, CFStringRef, CFErrorRef *);
extern bool ODRecordAuthenticationAllowed(ODRecordRef, CFErrorRef *);
extern bool ODRecordChangePassword(ODRecordRef, CFStringRef, CFStringRef, CFErrorRef *);
extern bool ODRecordSetNodeCredentialsWithBootstrapToken(ODRecordRef, CFStringRef, CFErrorRef *);
enum {
	kODErrorCredentialsInvalid = 5000, kODErrorCredentialsNotAuthorized = 5101, kODErrorCredentialsAccountNotFound = 5300, kODErrorCredentialsAccountDisabled = 5301,
	kODErrorCredentialsAccountInactive = 5303, kODErrorCredentialsAccountTemporarilyLocked = 5304, kODErrorCredentialsAccountLocked = 5305, kODErrorCredentialsPasswordExpired = 5400,
	kODErrorCredentialsPasswordChangeRequired = 5401, kODErrorCredentialsPasswordQualityFailed = 5402, kODErrorCredentialsPasswordUnrecoverable = 5408,
};

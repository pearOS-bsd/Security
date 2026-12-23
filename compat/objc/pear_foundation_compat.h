/* SPDX-License-Identifier: BSD-2-Clause
 * What the open Foundation headers of the build tree (dyld/tools/sdk/ravyn) lack and Apple's secd sources use; the methods exist in the Mac's Foundation
 * (shared cache) that the program binds to at run time.  Included into every Objective-C file of secd (build-secd.sh). */
#pragma once
#import <Foundation/Foundation.h>
#import <Foundation/NSXPCConnection.h>
#ifndef NS_ERROR_ENUM
typedef NSString *NSErrorDomain;
#define NS_ERROR_ENUM(_domain, _name) enum _name : NSInteger _name; enum __attribute__((ns_error_domain(_domain))) _name : NSInteger
#endif
@interface NSKeyedArchiver (PearCompat)
+ (NSData *)archivedDataWithRootObject:(id)object requiringSecureCoding:(BOOL)requiresSecureCoding error:(NSError **)error;
@end
@interface NSKeyedUnarchiver (PearCompat)
+ (id)unarchivedObjectOfClass:(Class)cls fromData:(NSData *)data error:(NSError **)error;
+ (id)unarchivedObjectOfClasses:(NSSet<Class> *)classes fromData:(NSData *)data error:(NSError **)error;
@end
@interface NSUUID : NSObject <NSCopying, NSSecureCoding>
+ (instancetype)UUID;
- (instancetype)initWithUUIDString:(NSString *)string;
- (instancetype)initWithUUIDBytes:(const unsigned char *)bytes;
- (void)getUUIDBytes:(unsigned char *)uuid;
@property (readonly, copy) NSString *UUIDString;
@end

@interface NSDictionary (PearCompatEnumerate)
- (void)enumerateKeysAndObjectsUsingBlock:(void (^)(id key, id obj, BOOL *stop))block;
@end

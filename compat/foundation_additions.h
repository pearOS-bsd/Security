/* Declarations that the open Foundation headers (dyld/tools/sdk "ravyn", older than 10.10) lack and Apple's trustd Objective-C files use; the methods and classes
 * come from the system's Foundation at run time (public API: NSDictionary/NSArray block enumeration, NSURL file paths, NSUUID).  Force-included by build.sh
 * for the files of upstream/apple-Security/trust/trustd that are compiled as they are.  SPDX-License-Identifier: BSD-2-Clause */
#pragma once
#import <Foundation/Foundation.h>
#include <Security/SecBase.h>
@interface NSArray (PearAdditions)
- (void)enumerateObjectsUsingBlock:(void (^)(id obj, NSUInteger idx, BOOL *stop))block;
+ (NSArray *)arrayWithContentsOfURL:(NSURL *)url error:(NSError **)error;
@end
@interface NSDictionary (PearAdditions)
- (void)enumerateKeysAndObjectsUsingBlock:(void (^)(id key, id obj, BOOL *stop))block;
+ (NSDictionary *)dictionaryWithContentsOfURL:(NSURL *)url error:(NSError **)error;
- (BOOL)writeToURL:(NSURL *)url error:(NSError **)error;
@end
@interface NSURL (PearAdditions)
+ (NSURL *)fileURLWithPath:(NSString *)path isDirectory:(BOOL)isDir;
- (const char *)fileSystemRepresentation;
@end
@interface NSUUID : NSObject
- (instancetype)initWithUUIDString:(NSString *)string;
- (instancetype)initWithUUIDBytes:(const unsigned char *)bytes;
- (NSString *)UUIDString;
@end

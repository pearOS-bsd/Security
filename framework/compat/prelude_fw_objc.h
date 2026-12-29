/* Declarations that the open Foundation headers lack, forced into the framework's Objective-C files. */
#pragma once
#import <Foundation/Foundation.h>
#include <os/activity.h>
typedef NSString *NSErrorDomain;
extern NSString * const NSDebugDescriptionErrorKey;
#ifndef NS_ERROR_ENUM
#define NS_ERROR_ENUM(_domain, _name) enum _name : NSInteger _name; enum _name : NSInteger
#endif
@interface NSUUID (PearFramework)
- (void)getUUIDBytes:(unsigned char *)bytes;
@end
@interface NSCoder (PearFramework)
- (id)decodeObjectOfClass:(Class)cls forKey:(NSString *)key;
- (id)decodeObjectOfClasses:(NSSet *)classes forKey:(NSString *)key;
@end
@interface NSDate (PearFramework)
+ (instancetype)now;
@end
/* classes and methods of the system's Foundation that sec_protocol and the keychain client files use */
#import <Foundation/NSXPCConnection.h>
typedef NSUInteger NSJSONReadingOptions;
typedef NSUInteger NSJSONWritingOptions;
enum { NSJSONReadingMutableContainers = 1, NSJSONWritingPrettyPrinted = 1, NSJSONWritingSortedKeys = 2 };
@interface NSJSONSerialization (PearFrameworkJSON)
+ (BOOL)isValidJSONObject:(id)obj;
@end
typedef NSInteger NSQualityOfService;
enum { NSQualityOfServiceUserInteractive = 0x21, NSQualityOfServiceUserInitiated = 0x19, NSQualityOfServiceUtility = 0x11, NSQualityOfServiceBackground = 0x09, NSQualityOfServiceDefault = -1 };
@interface NSOrderedSet : NSObject
@end
@interface NSMutableOrderedSet : NSOrderedSet
@end
@interface NSSet (PearFrameworkBlocks)
- (void)enumerateObjectsUsingBlock:(void (^)(id obj, BOOL *stop))block;
@end
@interface NSXPCConnection (PearFramework)
+ (NSXPCConnection *)currentConnection;
@end

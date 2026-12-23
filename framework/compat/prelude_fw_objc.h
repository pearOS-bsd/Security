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

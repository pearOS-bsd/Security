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
@interface NSOrderedSet : NSObject <NSSecureCoding, NSFastEnumeration>
@property(readonly) NSUInteger count;
+ (instancetype)orderedSetWithCapacity:(NSUInteger)n;
+ (instancetype)orderedSetWithCapacity:(NSUInteger)n NS_RETURNS_NOT_RETAINED;
- (instancetype)initWithArray:(NSArray *)array;
- (NSArray *)array;
@end
@interface NSMutableOrderedSet : NSOrderedSet
- (void)addObject:(id)object;
@end
@interface NSSet (PearFrameworkBlocks)
- (void)enumerateObjectsUsingBlock:(void (^)(id obj, BOOL *stop))block;
@end
@interface NSXPCConnection (PearFramework)
+ (NSXPCConnection *)currentConnection;
@end
typedef NSUInteger NSDataBase64DecodingOptions;
typedef NSUInteger NSDataBase64EncodingOptions;
enum { NSDataBase64DecodingIgnoreUnknownCharacters = 1 };
@interface NSData (PearFrameworkBase64)
- (instancetype)initWithBase64EncodedString:(NSString *)string options:(NSDataBase64DecodingOptions)options;
- (instancetype)initWithBase64EncodedData:(NSData *)data options:(NSDataBase64DecodingOptions)options;
- (NSString *)base64EncodedStringWithOptions:(NSDataBase64EncodingOptions)options;
- (NSData *)base64EncodedDataWithOptions:(NSDataBase64EncodingOptions)options;
@end
typedef NSString *NSErrorUserInfoKey;
enum { NSJSONWritingWithoutEscapingSlashes = 8 };
@interface NSKeyedUnarchiver (PearFramework)
- (instancetype)initForReadingFromData:(NSData *)data error:(NSError **)error;
@end
@interface NSKeyedArchiver (PearFramework)
- (instancetype)initRequiringSecureCoding:(BOOL)secure;
@property (readonly, strong) NSData *encodedData;
@end
@interface NSXPCListener (PearFramework)
- (void)invalidate;
- (void)_setQueue:(dispatch_queue_t)queue;
- (dispatch_queue_t)_queue;
@end
@interface NSXPCConnection (PearFrameworkQueue)
- (void)_setQueue:(dispatch_queue_t)queue;
@end
extern NSString * const NSMultipleUnderlyingErrorsKey;
extern NSString * const NSURLNameKey;
@interface NSBundle (PearFramework)
+ (NSBundle *)bundleWithURL:(NSURL *)url;
@end
#ifndef NS_REQUIRES_PROPERTY_DEFINITIONS
#define NS_REQUIRES_PROPERTY_DEFINITIONS __attribute__((objc_requires_property_definitions))
#endif
/* SFAnalytics and its SQLite store */
@interface NSTextCheckingResult : NSObject
- (NSRange)range;
- (NSRange)rangeAtIndex:(NSUInteger)idx;
@property (readonly) NSUInteger numberOfRanges;
@end
@interface NSRegularExpression : NSObject
+ (instancetype)regularExpressionWithPattern:(NSString *)pattern options:(NSUInteger)options error:(NSError **)error;
- (NSUInteger)numberOfMatchesInString:(NSString *)string options:(NSUInteger)options range:(NSRange)range;
- (NSTextCheckingResult *)firstMatchInString:(NSString *)string options:(NSUInteger)options range:(NSRange)range;
- (NSArray<NSTextCheckingResult *> *)matchesInString:(NSString *)string options:(NSUInteger)options range:(NSRange)range;
- (NSString *)stringByReplacingMatchesInString:(NSString *)string options:(NSUInteger)options range:(NSRange)range withTemplate:(NSString *)templ;
@end
typedef NSInteger NSDataCompressionAlgorithm;
enum { NSDataCompressionAlgorithmLZFSE = 0 };
@interface NSData (PearFrameworkCompress)
- (instancetype)compressedDataUsingAlgorithm:(NSDataCompressionAlgorithm)algorithm error:(NSError **)error;
@end
enum { NSFileWriteFileExistsError = 516, NSJSONReadingMutableLeaves = 2 };
extern NSString * const NSFilePosixPermissions;
extern NSString * const NSFileProtectionKey;
extern NSString * const NSFileProtectionCompleteUntilFirstUserAuthentication;
#ifndef NS_VALID_UNTIL_END_OF_SCOPE
#define NS_VALID_UNTIL_END_OF_SCOPE __attribute__((objc_precise_lifetime))
#endif
@interface NSXPCConnection (PearFrameworkXPC)
@property (readonly) void *_xpcConnection;
@end
@interface NSUserDefaults (PearFramework)
- (instancetype)initWithSuiteName:(NSString *)name;
@end
@interface NSData (PearFrameworkDecompress)
- (instancetype)decompressedDataUsingAlgorithm:(NSDataCompressionAlgorithm)algorithm error:(NSError **)error;
@end
@interface NSKeyedArchiver (PearFrameworkArchive)
+ (NSData *)archivedDataWithRootObject:(id)object requiringSecureCoding:(BOOL)secure error:(NSError **)error;
@end
@interface NSKeyedUnarchiver (PearFrameworkArchive)
+ (id)unarchivedObjectOfClass:(Class)cls fromData:(NSData *)data error:(NSError **)error;
+ (id)unarchivedObjectOfClasses:(NSSet *)classes fromData:(NSData *)data error:(NSError **)error;
@end
@interface NSXPCInterface (PearFramework)
- (void)setInterface:(NSXPCInterface *)ifc forSelector:(SEL)sel argumentIndex:(NSUInteger)arg ofReply:(BOOL)ofReply;
@end
/* SecTapToRadar */
@interface NSURLQueryItem : NSObject
+ (instancetype)queryItemWithName:(NSString *)name value:(NSString *)value;
- (instancetype)initWithName:(NSString *)name value:(NSString *)value;
@end
@interface NSURLComponents : NSObject
+ (instancetype)componentsWithString:(NSString *)string;
- (instancetype)initWithString:(NSString *)string;
@property (copy) NSString *scheme;
@property (copy) NSString *host;
@property (copy) NSString *path;
@property (copy) NSArray<NSURLQueryItem *> *queryItems;
@property (readonly) NSURL *URL;
@end
/* SecCBOR.m */
enum { NSPointerFunctionsStrongMemory = 0 };
@interface NSMapTable (PearFramework)
- (instancetype)initWithKeyOptions:(NSUInteger)keyOptions valueOptions:(NSUInteger)valueOptions capacity:(NSUInteger)capacity;
- (NSDictionary *)dictionaryRepresentation;
@property (readonly) NSUInteger count;
@end
@interface NSLocale (PearFramework)
+ (instancetype)localeWithLocaleIdentifier:(NSString *)identifier;
@end
@interface NSDateFormatter (PearFrameworkLocale)
@property (copy) NSLocale *locale;
@end

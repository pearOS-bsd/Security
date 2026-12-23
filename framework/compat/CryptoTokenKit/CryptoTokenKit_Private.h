/* The part of CryptoTokenKit.framework (from the shared cache, loaded at the first use) that Security calls.  Declarations only.  The error codes and the
 * operations 1..4 are the public ones (TKError.h, TKToken.h); Decapsulate = 1003 and the status values WillStart = 0, WillEnd = 1 are the ones the Mac's
 * Security.framework passes (SecCTKKeyCopyOperationResult of macOS 26.7.2, docs development/SECURITY-FRAMEWORK.md). */
#pragma once
#import <Foundation/Foundation.h>
typedef NS_ENUM(NSInteger, TKErrorCode) {
	TKErrorCodeNotImplemented = -1, TKErrorCodeCommunicationError = -2, TKErrorCodeCorruptedData = -3, TKErrorCodeCanceledByUser = -4,
	TKErrorCodeAuthenticationFailed = -5, TKErrorCodeObjectNotFound = -6, TKErrorCodeTokenNotFound = -7, TKErrorCodeBadParameter = -8,
	TKErrorCodeAuthenticationNeeded = -9,
};
typedef NS_ENUM(NSInteger, TKTokenOperation) {
	TKTokenOperationNone = 0, TKTokenOperationReadData = 1, TKTokenOperationSignData = 2, TKTokenOperationDecryptData = 3,
	TKTokenOperationPerformKeyExchange = 4, TKTokenOperationDecapsulate = 1003,
};
typedef NS_ENUM(NSInteger, TKClientOperationStatus) { TKClientOperationStatusWillStart = 0, TKClientOperationStatusWillEnd = 1 };
@class LAContext, TKClientTokenSession;
@interface TKClientToken : NSObject
- (instancetype)initWithTokenID:(NSString *)tokenID;
@property (readonly) NSString *tokenID;
@property BOOL canRequireCardInsertion;
- (void)notifyOperation:(TKTokenOperation)operation forToken:(NSString *)tokenID withStatus:(TKClientOperationStatus)status;
@end
@interface TKClientTokenObject : NSObject
@property (readonly) TKClientTokenSession *session;
@property (readonly) NSData *objectID;
@property (readonly) NSData *value;
@property (readonly) NSData *publicKey;
@property (readonly) id accessControl;
@property (readonly) NSDictionary *keychainAttributes;
- (id)operation:(TKTokenOperation)operation data:(NSData *)data algorithms:(NSArray *)algorithms parameters:(NSDictionary *)parameters error:(NSError **)error;
- (NSData *)attestKeyObject:(TKClientTokenObject *)key nonce:(NSData *)nonce error:(NSError **)error;
- (BOOL)bumpKeyWithError:(NSError **)error;
- (BOOL)commitKeyWithError:(NSError **)error;
@end
@interface TKClientTokenSession : NSObject
- (instancetype)initWithToken:(TKClientToken *)token LAContext:(LAContext *)context parameters:(NSDictionary *)parameters error:(NSError **)error;
- (TKClientTokenObject *)objectForObjectID:(NSData *)objectID error:(NSError **)error;
- (TKClientTokenObject *)createObjectWithAttributes:(NSDictionary *)attributes error:(NSError **)error;
- (BOOL)deleteObject:(NSData *)objectID error:(NSError **)error;
@property (readonly) TKClientToken *token;
@property (readonly) LAContext *LAContext;
@property (readonly) NSDictionary *parameters;
@property BOOL authenticateWhenNeeded;
@end
@interface TKTLVBERRecord : NSObject
- (instancetype)initWithPropertyList:(id)data;
+ (instancetype)recordFromData:(NSData *)data;
@property (readonly) NSData *data;
@property (readonly) NSData *value;
@property (readonly) UInt32 tag;
@end

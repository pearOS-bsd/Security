/* Declarations of the public NSURLSession API (Foundation, macOS 10.9 and later), written for pearOS: the open Foundation headers used to build trustd are
 * older than NSURLSession.  The classes themselves come from the Foundation of the system at run time.  SPDX-License-Identifier: BSD-2-Clause */
#pragma once
#import <Foundation/Foundation.h>
@class NSURLSession, NSURLSessionTask, NSURLSessionDataTask, NSURLSessionConfiguration;
typedef NS_ENUM(NSInteger, NSURLSessionResponseDisposition) { NSURLSessionResponseCancel = 0, NSURLSessionResponseAllow = 1, NSURLSessionResponseBecomeDownload = 2 };
typedef NS_ENUM(NSInteger, NSURLSessionAuthChallengeDisposition) { NSURLSessionAuthChallengeUseCredential = 0, NSURLSessionAuthChallengePerformDefaultHandling = 1, NSURLSessionAuthChallengeCancelAuthenticationChallenge = 2, NSURLSessionAuthChallengeRejectProtectionSpace = 3 };
@protocol NSURLSessionDelegate <NSObject> @optional @end
@protocol NSURLSessionTaskDelegate <NSURLSessionDelegate> @optional @end
@protocol NSURLSessionDataDelegate <NSURLSessionTaskDelegate> @optional @end
@interface NSURLSessionConfiguration : NSObject
+ (NSURLSessionConfiguration *)ephemeralSessionConfiguration;
@property (copy) NSDictionary *HTTPAdditionalHeaders;
@property NSInteger TLSMinimumSupportedProtocol;	/* SSLProtocol: kTLSProtocol12 = 8 */
@property (strong) id HTTPCookieStorage;
@property (strong) id URLCache;
@property NSTimeInterval timeoutIntervalForRequest;
@property NSTimeInterval timeoutIntervalForResource;
@property BOOL discretionary;
@end
@interface NSURLSessionTask : NSObject
@property (copy) NSString *taskDescription;
@property (readonly) int64_t countOfBytesReceived;
@property (readonly) int64_t countOfBytesExpectedToReceive;
- (void)resume;
- (void)cancel;
@end
@interface NSURLSessionDataTask : NSURLSessionTask @end
@interface NSURLSession : NSObject
+ (NSURLSession *)sessionWithConfiguration:(NSURLSessionConfiguration *)configuration delegate:(id)delegate delegateQueue:(NSOperationQueue *)queue;
- (NSURLSessionDataTask *)dataTaskWithURL:(NSURL *)url;
- (NSURLSessionDataTask *)dataTaskWithURL:(NSURL *)url completionHandler:(void (^)(NSData *data, NSURLResponse *response, NSError *error))completionHandler;
@property (readonly, retain) id delegate;
- (void)finishTasksAndInvalidate;
- (void)invalidateAndCancel;
@end

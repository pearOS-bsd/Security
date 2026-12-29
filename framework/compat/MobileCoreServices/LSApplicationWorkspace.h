/* LaunchServices (private): the call SecTapToRadar.m makes.  BSD-2-Clause. */
#pragma once
#import <Foundation/Foundation.h>
__attribute__((weak_import))
@interface LSApplicationWorkspace : NSObject
+ (instancetype)defaultWorkspace;
- (BOOL)openSensitiveURL:(NSURL *)url withOptions:(NSDictionary *)options;
- (BOOL)openURL:(NSURL *)url;
- (void)openURL:(NSURL *)url configuration:(id)configuration completionHandler:(void (^)(NSDictionary *, NSError *))handler;
@end

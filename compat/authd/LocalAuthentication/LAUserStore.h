/* SPDX-License-Identifier: BSD-2-Clause
 * LocalAuthentication (private): the user store and the credential calls authd (engine.m) uses; declarations written from that use, the framework of the system provides them. */
#pragma once
#import <Foundation/Foundation.h>
#include <CoreFoundation/CoreFoundation.h>
@interface LAUser : NSObject
- (BOOL)logOut:(NSError **)error;
- (BOOL)lock:(NSError **)error;
@end
@interface LAUserStore : NSObject
+ (instancetype)sharedStore;
- (LAUser *)fetchUserByUUID:(NSUUID *)uuid;
@end

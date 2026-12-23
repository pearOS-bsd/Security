/* SPDX-License-Identifier: BSD-2-Clause
 * The part of OpenDirectory.framework's public API that authd uses (od.m): the classes are the system's, bound at run time. */
#pragma once
#import <Foundation/Foundation.h>
typedef const struct __ODSession *ODSessionRef;
extern ODSessionRef kODSessionDefault;
@class ODSession;
typedef uint32_t ODNodeType;
enum { kODNodeTypeLocalNodes = 0x2200 };
@interface ODNode : NSObject
+ (instancetype)nodeWithSession:(ODSession *)inSession type:(ODNodeType)inType error:(NSError **)outError;
- (id)customFunction:(NSString *)function payload:(id)payload error:(NSError **)error;
@end

/* policygraph.m only: the open Foundation headers declare NSHashTable as a C structure; the Mac's (the one bound at run time) is a class.  SPDX-License-Identifier: BSD-2-Clause */
#pragma once
#define NSHashTable __open_NSHashTable
#import <Foundation/Foundation.h>
#undef NSHashTable
@interface NSHashTable<ObjectType> : NSObject <NSFastEnumeration>
+ (instancetype)weakObjectsHashTable;
- (void)addObject:(ObjectType)object;
- (void)removeObject:(ObjectType)object;
- (BOOL)containsObject:(ObjectType)object;
- (ObjectType)anyObject;
@property (readonly) NSUInteger count;
@property (readonly, copy) NSArray<ObjectType> *allObjects;
@end

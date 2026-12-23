/* SPDX-License-Identifier: BSD-2-Clause */
#import <Foundation/Foundation.h>
enum { TYPE_VARINT = 0, TYPE_FIXED64 = 1, TYPE_LENDELIM = 2, TYPE_STARTGROUP = 3, TYPE_END_GROUP = 4, TYPE_FIXED32 = 5 };
/* NSString and NSData are NSCopying in the Mac's Foundation; the open headers of the build tree do not say so */
@interface NSString (PBCompatCopying)
- (id)copyWithZone:(NSZone *)zone;
@end
@interface NSData (PBCompatCopying)
- (id)copyWithZone:(NSZone *)zone;
@end

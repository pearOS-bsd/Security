/* SPDX-License-Identifier: BSD-2-Clause
 * What the open Foundation headers of the build tree lack and authd's Objective-C sources use (the methods exist in the Mac's Foundation, the program binds at run time). */
#pragma once
#import <Foundation/Foundation.h>
@interface NSString (PearAuthdCompat)
- (BOOL)containsString:(NSString *)str;
@end
enum { NSFileWriteFileExistsError = 516 };
@interface NSDictionary (PearAuthdCompat)
+ (NSDictionary *)dictionaryWithContentsOfURL:(NSURL *)url error:(NSError **)error;
@end

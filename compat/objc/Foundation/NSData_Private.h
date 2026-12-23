/* SPDX-License-Identifier: BSD-2-Clause
 * The private NSData call that Apple's securityd/src/keychainstasherinterface.m uses (a data object that zeroes its bytes when it is freed); the method is in the Mac's Foundation. */
#import <Foundation/Foundation.h>
@interface NSData (PearPrivate)
+ (instancetype)_newZeroingDataWithBytes:(const void *)bytes length:(NSUInteger)length;
@end

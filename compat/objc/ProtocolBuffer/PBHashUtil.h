/* SPDX-License-Identifier: BSD-2-Clause */
#import <Foundation/Foundation.h>
static inline NSUInteger PBHashInt(NSUInteger v) { return v * 2654435761u; }

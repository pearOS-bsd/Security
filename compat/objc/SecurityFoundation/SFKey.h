/* SPDX-License-Identifier: BSD-2-Clause
 * Our own declarations of the part of SecurityFoundation.framework that secd's V7 keychain items use (the classes are in the Mac's shared cache). */
#import <Foundation/Foundation.h>
/* the classes are named with a leading underscore in the framework; the headers alias them */
@class _SFKeySpecifier, _SFAESKeySpecifier, _SFKey, _SFSymmetricKey, _SFAESKey;
@compatibility_alias SFKeySpecifier _SFKeySpecifier;
@compatibility_alias SFAESKeySpecifier _SFAESKeySpecifier;
@compatibility_alias SFKey _SFKey;
@compatibility_alias SFSymmetricKey _SFSymmetricKey;
@compatibility_alias SFAESKey _SFAESKey;
/* values read from the real class on macOS 26.7.2 (tests: -[_SFAESKeySpecifier keyLengthInBytes] answers 16, 24, 32 for 0, 1, 2 and raises for anything else) */
typedef NS_ENUM(NSInteger, SFAESKeyBitSize) { SFAESKeyBitSize128 = 0, SFAESKeyBitSize192 = 1, SFAESKeyBitSize256 = 2 };
@interface _SFKeySpecifier : NSObject <NSSecureCoding, NSCopying>
@end
@interface _SFAESKeySpecifier : _SFKeySpecifier
- (instancetype)initWithBitSize:(SFAESKeyBitSize)bitSize;
@end
@interface _SFKey : NSObject <NSSecureCoding>
@end
@interface _SFSymmetricKey : _SFKey
@end
@interface _SFAESKey : _SFSymmetricKey
@property (readonly) NSData *keyData;
- (instancetype)initRandomKeyWithSpecifier:(SFAESKeySpecifier *)keySpecifier error:(NSError **)error;
- (instancetype)initWithData:(NSData *)data specifier:(SFAESKeySpecifier *)keySpecifier error:(NSError **)error;
@end

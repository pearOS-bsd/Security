/* SPDX-License-Identifier: BSD-2-Clause */
#import <SecurityFoundation/SFKey.h>
@class _SFCiphertext, _SFAuthenticatedCiphertext, _SFEncryptionOperation, _SFAuthenticatedEncryptionOperation;
@compatibility_alias SFCiphertext _SFCiphertext;
@compatibility_alias SFAuthenticatedCiphertext _SFAuthenticatedCiphertext;
@compatibility_alias SFEncryptionOperation _SFEncryptionOperation;
@compatibility_alias SFAuthenticatedEncryptionOperation _SFAuthenticatedEncryptionOperation;
@interface _SFCiphertext : NSObject <NSSecureCoding>
@end
@interface _SFAuthenticatedCiphertext : _SFCiphertext
@end
@interface _SFEncryptionOperation : NSObject
@end
@interface _SFAuthenticatedEncryptionOperation : _SFEncryptionOperation
- (instancetype)initWithKeySpecifier:(SFAESKeySpecifier *)keySpecifier;
- (SFCiphertext *)encrypt:(NSData *)plaintext withKey:(SFKey *)key error:(NSError **)error;
- (NSData *)decrypt:(SFCiphertext *)ciphertext withKey:(SFKey *)key error:(NSError **)error;
@end

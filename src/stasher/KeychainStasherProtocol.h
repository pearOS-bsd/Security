/* SPDX-License-Identifier: BSD-2-Clause
 * The protocol of the keychain stasher agent (com.apple.security.KeychainStasher).  Apple's header is not in the open source; this is written from the Objective-C
 * metadata of /usr/libexec/KeychainStasher on macOS 26.7.2 (Security-61901.160.44.702.12): the method type encodings are
 *   stashKey:withReply:   v32@0:8@"NSData"16@?<v@?@"NSError">24
 *   loadKeyWithReply:     v24@0:8@?<v@?@"NSData"@"NSError">16 */
#import <Foundation/Foundation.h>

@protocol KeychainStasherProtocol
- (void)stashKey:(NSData *)key withReply:(void (^)(NSError *))reply;
- (void)loadKeyWithReply:(void (^)(NSData *, NSError *))reply;
@end

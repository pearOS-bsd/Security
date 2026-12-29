/* SecurityFoundation (closed): the key pair class SOSFullPeerInfo.m loads at run time.  BSD-2-Clause. */
#pragma once
#import <Foundation/Foundation.h>
#import <Security/Security.h>
@interface SFECKeyPair : NSObject
- (instancetype)initWithSecKey:(SecKeyRef)key;
@property (readonly) NSData *keyData;
@property (readonly) id publicKey;
@end

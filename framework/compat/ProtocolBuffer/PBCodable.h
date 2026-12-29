/* ProtocolBuffer.framework (private): the class the generated protobuf files of keychain/ot subclass.  BSD-2-Clause. */
#pragma once
#import <Foundation/Foundation.h>
@class PBDataReader, PBDataWriter;
@interface PBCodable : NSObject
- (instancetype)initWithData:(NSData *)data;
- (NSString *)formattedText;
- (NSData *)data;
@end

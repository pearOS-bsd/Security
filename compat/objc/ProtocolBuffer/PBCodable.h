/* SPDX-License-Identifier: BSD-2-Clause
 * Our own declarations (not Apple's header) of the part of the private ProtocolBuffer.framework that secd's generated protobuf classes use.  The classes and
 * functions themselves are in the Mac's shared cache and bind at run time, as every other Apple framework of the Mach-O programs of pearOS. */
#import <Foundation/Foundation.h>
#import <ProtocolBuffer/PBConstants.h>
#import <ProtocolBuffer/PBDataReader.h>
#import <ProtocolBuffer/PBDataWriter.h>
@interface PBCodable : NSObject
- (instancetype)initWithData:(NSData *)data;
- (NSData *)data;
- (BOOL)readFrom:(PBDataReader *)reader;
- (void)writeTo:(PBDataWriter *)writer;
- (NSDictionary *)dictionaryRepresentation;
@end

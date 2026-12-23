/* SPDX-License-Identifier: BSD-2-Clause
 * see PBCodable.h */
#import <Foundation/Foundation.h>
@interface PBDataWriter : NSObject
@end
extern void PBDataWriterWriteDataField(PBDataWriter *writer, NSData *value, uint32_t tag);
extern void PBDataWriterWriteStringField(PBDataWriter *writer, NSString *value, uint32_t tag);
extern void PBDataWriterWriteInt32Field(PBDataWriter *writer, int32_t value, uint32_t tag);
extern void PBDataWriterWriteUint32Field(PBDataWriter *writer, uint32_t value, uint32_t tag);

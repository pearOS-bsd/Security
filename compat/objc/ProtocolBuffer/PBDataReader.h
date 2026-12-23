/* SPDX-License-Identifier: BSD-2-Clause
 * see PBCodable.h */
#import <Foundation/Foundation.h>
@interface PBDataReader : NSObject
- (instancetype)initWithData:(NSData *)data;
@end
extern NSData *PBReaderReadData(PBDataReader *reader);
extern NSString *PBReaderReadString(PBDataReader *reader);
extern BOOL PBReaderSkipValueWithTag(PBDataReader *reader, uint32_t tag, uint8_t type);
/* inline in Apple's header (the framework does not export them): the same through the class's methods (found with tests/objcdump on the Mac's ProtocolBuffer) */
@interface PBDataReader (PearCompat)
- (BOOL)hasMoreData;
- (BOOL)hasError;
- (void)readTag:(uint32_t *)tag type:(uint8_t *)type;
- (int32_t)readInt32;
- (uint32_t)readUint32;
@end
static inline BOOL PBReaderHasMoreData(PBDataReader *r) { return [r hasMoreData]; }
static inline BOOL PBReaderHasError(PBDataReader *r) { return [r hasError]; }
static inline void PBReaderReadTag32AndType(PBDataReader *r, uint32_t *tag, uint8_t *type) { [r readTag:tag type:type]; }
static inline int32_t PBReaderReadInt32(PBDataReader *r) { return [r readInt32]; }
static inline uint32_t PBReaderReadUint32(PBDataReader *r) { return [r readUint32]; }

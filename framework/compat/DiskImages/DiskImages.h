/* What the disk image reps of code signing take from DiskImages (closed): the UDIF trailer ("koly", 512 bytes, big endian), a documented
 * file format.  BSD-2-Clause. */
#pragma once
#include <stdint.h>
typedef struct {
	uint32_t type, size, data[32];
} PearUDIFChecksum;
typedef struct __attribute__((packed)) {
	uint32_t fUDIFSignature;		/* 'koly' */
	uint32_t fUDIFVersion;
	uint32_t fUDIFHeaderSize;
	uint32_t fUDIFFlags;
	uint64_t fUDIFRunningDataForkOffset, fUDIFDataForkOffset, fUDIFDataForkLength, fUDIFRsrcForkOffset, fUDIFRsrcForkLength;
	uint32_t fUDIFSegmentNumber, fUDIFSegmentCount;
	uint8_t fUDIFSegmentID[16];
	PearUDIFChecksum fUDIFDataForkChecksum;
	uint64_t fUDIFXMLOffset, fUDIFXMLLength;
	uint8_t reserved1[64];
	uint64_t fUDIFCodeSignOffset, fUDIFCodeSignLength;
	uint8_t reserved2[40];
	PearUDIFChecksum fUDIFMasterChecksum;
	uint32_t fUDIFImageVariant;
	uint64_t fUDIFSectorCount;
	uint32_t reserved3, reserved4, reserved5;
} UDIFFileHeader;
_Static_assert(sizeof(UDIFFileHeader) == 512, "UDIF trailer");
#define kUDIFSignature 0x6B6F6C79

typedef uint64_t di_filepos_t;	/* file offsets of DiskImages */

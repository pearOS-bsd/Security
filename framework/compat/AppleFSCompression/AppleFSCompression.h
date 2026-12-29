/* AppleFSCompression.framework (private, closed header) as code signing uses it.  BSD-2-Clause. */
#pragma once
#include <CoreFoundation/CoreFoundation.h>
#include <stdbool.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct __CompressionQueueContext *CompressionQueueContext;
typedef struct {
	uint32_t compressionType;
	uint64_t compressedSize;
	uint64_t reserved[30];	/* the library fills more than the two fields that are read */
} cmpInfo;
extern const CFStringRef kAFSCCompressionTypes;
int queryCompressionInfo(const char *path, cmpInfo *info);
CompressionQueueContext CreateCompressionQueue(void *, void *, void *, void *, CFDictionaryRef options);
bool CompressFile(CompressionQueueContext, const char *path, void *);
void FinishCompressionAndCleanUp(CompressionQueueContext);
#ifdef __cplusplus
}
#endif

// SPDX-License-Identifier: BSD-2-Clause
// AppleFSCompression.framework as code signing uses it.  pearOS' file systems have no decmpfs: every file is uncompressed (type 0) and none can be
// compressed, which the calls answer truthfully.
#include <CoreFoundation/CoreFoundation.h>
#include <sys/stat.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#define EXPORT __attribute__((visibility("default")))
typedef struct { uint32_t compressionType; uint64_t compressedSize; uint64_t reserved[30]; } cmpInfo;
EXPORT const CFStringRef kAFSCCompressionTypes = CFSTR("CompressionTypes");
EXPORT int queryCompressionInfo(const char *path, cmpInfo *info) {
	struct stat st;
	if (!path || !info) return -1;
	memset(info, 0, sizeof(*info));
	return lstat(path, &st) ? -1 : 0;
}
EXPORT void *CreateCompressionQueue(void *a, void *b, void *c, void *d, CFDictionaryRef options) { (void)a; (void)b; (void)c; (void)d; (void)options; return calloc(1, 1); }
EXPORT bool CompressFile(void *queue, const char *path, void *context) { (void)queue; (void)path; (void)context; return false; }
EXPORT bool FinishCompressionAndCleanUp(void *queue) { free(queue); return true; }

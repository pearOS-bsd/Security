/* SPDX-License-Identifier: BSD-2-Clause
 * SecTaskCreateFromSelf and SecTaskCopyValueForEntitlement for a root that has no whole Security.framework yet (libarchive, so bsdtar and cpio, call
 * only these two). Real answers: the XML entitlements of this process, from csops. Replaced by framework/ (Apple's sources) once that loads there. */
typedef const void *CFTypeRef, *CFAllocatorRef, *CFStringRef, *CFDataRef, *CFDictionaryRef, *SecTaskRef;
typedef unsigned long CFTypeID;
typedef long CFIndex;
extern CFDataRef CFDataCreate(CFAllocatorRef, const unsigned char *, CFIndex);
extern CFTypeRef CFPropertyListCreateWithData(CFAllocatorRef, CFDataRef, unsigned long, long *, CFTypeRef *);
extern CFTypeID CFGetTypeID(CFTypeRef);
extern CFTypeID CFDictionaryGetTypeID(void);
extern const void *CFDictionaryGetValue(CFDictionaryRef, const void *);
extern CFTypeRef CFRetain(CFTypeRef);
extern void CFRelease(CFTypeRef);
extern int csops(int pid, unsigned int op, void *buffer, unsigned long size);
extern int getpid(void);
extern void *malloc(unsigned long);
extern void free(void *);
#define EXPORT __attribute__((visibility("default")))
#define CS_OPS_ENTITLEMENTS_BLOB 7

EXPORT SecTaskRef SecTaskCreateFromSelf(CFAllocatorRef allocator)
{
	return CFDataCreate(allocator, (const unsigned char *)"", 0);	/* an object to CFRelease; the only task is this process */
}

/* NULL without an error: the process does not have the entitlement */
EXPORT CFTypeRef SecTaskCopyValueForEntitlement(SecTaskRef task, CFStringRef entitlement, CFTypeRef *error)
{
	enum { SIZE = 1 << 16 };
	unsigned char *blob = malloc(SIZE);
	CFTypeRef value = 0;
	if (error) *error = 0;
	(void)task;
	if (blob && !csops(getpid(), CS_OPS_ENTITLEMENTS_BLOB, blob, SIZE)) {
		unsigned long length = (unsigned long)blob[4] << 24 | blob[5] << 16 | blob[6] << 8 | blob[7];	/* magic 0xfade7171, length, XML */
		if (length > 8 && length <= SIZE) {
			CFDataRef data = CFDataCreate(0, blob + 8, (CFIndex)(length - 8));
			CFTypeRef list = CFPropertyListCreateWithData(0, data, 0, 0, 0);
			if (list && CFGetTypeID(list) == CFDictionaryGetTypeID() && (value = CFDictionaryGetValue(list, entitlement))) CFRetain(value);
			if (list) CFRelease(list);
			CFRelease(data);
		}
	}
	free(blob);
	return value;
}

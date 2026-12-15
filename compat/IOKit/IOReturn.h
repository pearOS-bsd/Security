#pragma once
#include <mach/mach.h>
typedef kern_return_t IOReturn;
#define kIOReturnSuccess 0
#define kIOReturnError 0xe00002bc
#define kIOReturnNotPrivileged 0xe00002c1
#define kIOReturnNotPermitted 0xe00002e2
#define kIOReturnBadArgument 0xe00002c2
#define kIOReturnNotFound 0xe00002f0
#define kIOReturnNoMemory 0xe00002bd
#define kIOReturnUnsupported 0xe00002c7

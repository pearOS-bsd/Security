/* IOKit.framework's XML plist reader, as SecTask.c calls it. */
#pragma once
#include <CoreFoundation/CoreFoundation.h>
CFTypeRef IOCFUnserialize(const char *buffer, CFAllocatorRef allocator, CFOptionFlags options, CFStringRef *errorString);

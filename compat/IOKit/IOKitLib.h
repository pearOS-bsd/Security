#pragma once
#include <mach/mach.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOReturn.h>
typedef mach_port_t io_object_t, io_registry_entry_t, io_service_t;
#define kIOMainPortDefault ((mach_port_t)0)
#define kIODeviceTreePlane "IODeviceTree"
io_registry_entry_t IORegistryEntryFromPath(mach_port_t mp, const char *path);
CFTypeRef IORegistryEntryCreateCFProperty(io_registry_entry_t e, CFStringRef key, CFAllocatorRef a, uint32_t options);
kern_return_t IOObjectRelease(io_object_t o);

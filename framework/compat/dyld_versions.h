/* dyld_priv.h constants newer than the SDK headers here.  BSD-2-Clause. */
#pragma once
#include <mach-o/dyld_priv.h>
#ifndef dyld_platform_version_macOS_10_13
#define dyld_platform_version_macOS_10_13 ((dyld_build_version_t){ .platform = 1, .version = 0x000a0d00 })
#endif

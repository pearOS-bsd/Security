/* csutilities.cpp declares Apple's Copyfile wrapper; ../compat/copyfile.h has not the state setters.  The wrapper is not reachable from the plugin (the linker
 * drops it), so declarations are enough.  The same for asl_vlog of MessageTrace.  BSD-2-Clause. */
#pragma once
#ifdef __cplusplus
#include <copyfile.h>
extern "C" int copyfile_state_set(copyfile_state_t state, uint32_t flag, const void *src);
#include <asl.h>
#include <cstdarg>
extern "C" int asl_vlog(aslclient asl, aslmsg msg, int level, const char *format, va_list ap);
#endif

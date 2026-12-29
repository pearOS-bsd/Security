/* C linkage for a libproc call whose header has no extern "C".  BSD-2-Clause. */
#pragma once
#include <stdint.h>
#ifdef __cplusplus
extern "C"
#endif
int proc_pidpath(int pid, void *buffer, uint32_t buffersize);

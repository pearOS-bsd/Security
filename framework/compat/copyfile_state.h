/* copyfile(3) state calls that compat/copyfile.h lacks (public API).  BSD-2-Clause. */
#pragma once
#include <copyfile.h>
#ifdef __cplusplus
extern "C" {
#endif
int copyfile_state_set(copyfile_state_t state, uint32_t flag, const void *src);
int copyfile_state_get(copyfile_state_t state, uint32_t flag, void *dst);
#ifdef __cplusplus
}
#endif
#define COPYFILE_STATE_SRC_FD 1
#define COPYFILE_STATE_DST_FD 3
#define COPYFILE_STATE_STATUS_CB 6
#define COPYFILE_STATE_STATUS_CTX 7

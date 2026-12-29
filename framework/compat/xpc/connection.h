/* BSD-2-Clause */
#pragma once
#include <xpc/xpc.h>
#ifdef __cplusplus
extern "C" {
#endif
xpc_object_t xpc_fd_create(int fd);
int xpc_fd_dup(xpc_object_t);
xpc_connection_t xpc_dictionary_get_remote_connection(xpc_object_t);
#ifdef __cplusplus
}
#endif

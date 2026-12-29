/* xpc_connection_get_audit_token (SPI), C linkage.  BSD-2-Clause. */
#pragma once
#include <xpc/xpc.h>
#include <mach/message.h>
#ifdef __cplusplus
extern "C"
#endif
void xpc_connection_get_audit_token(xpc_connection_t connection, audit_token_t *token);

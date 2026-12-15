#pragma once
#include <xpc/xpc.h>
#include <bsm/audit.h>
void xpc_connection_get_audit_token(xpc_connection_t c, audit_token_t *token);
bool xpc_user_sessions_enabled(void);
uid_t xpc_user_sessions_get_foreground_uid(void *error);
uid_t xpc_connection_get_asid(xpc_connection_t c);

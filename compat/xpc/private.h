#pragma once
#include <xpc/xpc.h>
#include <bsm/audit.h>
void xpc_connection_get_audit_token(xpc_connection_t c, audit_token_t *token);
bool xpc_user_sessions_enabled(void);
uid_t xpc_user_sessions_get_foreground_uid(void *error);
uid_t xpc_connection_get_asid(xpc_connection_t c);
mach_port_t xpc_dictionary_copy_mach_send(xpc_object_t xdict, const char *key);
void xpc_connection_set_target_uid(xpc_connection_t connection, uid_t uid);
void xpc_connection_set_instance(xpc_connection_t connection, uuid_t instance);
void xpc_dictionary_set_mach_send(xpc_object_t xdict, const char *key, mach_port_t port);

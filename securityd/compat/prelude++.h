/* C++ side of compat/prelude.h for the legacy securityd build (ours).  SPDX-License-Identifier: BSD-2-Clause
 * prelude.h writes enums the C way (a typedef plus "enum name : type"), which C++ refuses: use Apple's C++ form. */
#pragma once
#ifdef __cplusplus
extern "C" {
#endif
#include <sandbox.h>	/* prelude.h includes it, outside extern "C" */
#ifdef __cplusplus
}
#endif
#include "../../compat/prelude.h"
#undef __CF_ENUM2
#undef CF_ENUM
#undef CF_OPTIONS
#undef CF_CLOSED_ENUM
#define __CF_ENUM2(type, name) type name; enum : type
#define CF_ENUM(...) __CF_PICK(__VA_ARGS__, __CF_ENUM2, __CF_ENUM1)(__VA_ARGS__)
#define CF_OPTIONS(...) CF_ENUM(__VA_ARGS__)
#define CF_CLOSED_ENUM(...) CF_ENUM(__VA_ARGS__)
/* availability names of the old SDK spelling */
#define AVAILABLE_MAC_OS_X_VERSION_10_13_AND_LATER
#define AVAILABLE_MAC_OS_X_VERSION_10_14_AND_LATER
#define AVAILABLE_MAC_OS_X_VERSION_10_15_AND_LATER
#define AVAILABLE_MAC_OS_X_VERSION_10_16_AND_LATER
#define AVAILABLE_MAC_OS_X_VERSION_11_0_AND_LATER
/* the audit token accessors (libbsm of the system); Apple's libbsm.h declares them, the OpenBSM copy of ours does not */
#include <sys/types.h>
#include <mach/mach.h>
#include <bsm/audit.h>
#ifdef __cplusplus
extern "C" {
#endif
uid_t audit_token_to_auid(audit_token_t); uid_t audit_token_to_euid(audit_token_t); gid_t audit_token_to_egid(audit_token_t); uid_t audit_token_to_ruid(audit_token_t);
gid_t audit_token_to_rgid(audit_token_t); pid_t audit_token_to_pid(audit_token_t); au_asid_t audit_token_to_asid(audit_token_t); int audit_token_to_pidversion(audit_token_t);
void audit_token_to_au32(audit_token_t atoken, uid_t *auidp, uid_t *euidp, gid_t *egidp, uid_t *ruidp, gid_t *rgidp, pid_t *pidp, au_asid_t *asidp, au_tid_t *tidp);
#ifdef __cplusplus
}
#endif
/* XPC SPI (xpc_private.h): the security agent connection of securityd runs as the user.  The C headers of the SDK tree have no extern "C" of their own. */
#ifdef __cplusplus
extern "C" {
#endif
#include <xpc/xpc.h>
#include <os/log.h>
#include <CommonCrypto/CommonDigest.h>
#include <sandbox.h>
void xpc_connection_set_target_uid(xpc_connection_t connection, uid_t uid);
void xpc_connection_set_instance(xpc_connection_t connection, uuid_t uuid);
void xpc_dictionary_set_mach_send(xpc_object_t xdict, const char *key, mach_port_t port);
mach_port_t xpc_dictionary_copy_mach_send(xpc_object_t xdict, const char *key);
#ifdef __cplusplus
}
#endif
#ifdef __cplusplus
extern "C" bool _SecProtectLoginKeychainWithDP(void);
#endif

/* dyld.h of the SDK tree uses this one, nothing else defines it */
#ifndef DYLD_EXCLAVEKIT_UNAVAILABLE
#define DYLD_EXCLAVEKIT_UNAVAILABLE
#endif

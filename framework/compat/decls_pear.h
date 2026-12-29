/* Prototypes of exported functions which the sources call without a header of this SDK declaring them.  Without one the call is compiled as
 * returning int: a returned pointer loses its upper half (a crash in SecTrustEvaluate).  build.sh makes a missing prototype an error.  BSD-2-Clause. */
#pragma once
#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecBase.h>
#include <Security/SecRandom.h>
#include <mach/message.h>
#include <xpc/xpc.h>
#include <corecrypto/ccrsa.h>
#ifdef __cplusplus
extern "C" {
#endif
void os_activity_scope_enter();	/* (activity, scope state): argument types live in os/activity.h, absent here */
void os_activity_scope_leave();
#ifdef PEAR_DECL_SECKEY
#include <Security/SecKey.h>
size_t SecKeyGetSize(SecKeyRef key, int which);
#endif
unsigned char *SHA1(const unsigned char *d, size_t n, unsigned char *md);
CFDateFormatterRef CFDateFormatterCreateISO8601Formatter(CFAllocatorRef allocator, CFOptionFlags options);
struct _tls_handshake_s;
int tls_handshake_get_session_warning(struct _tls_handshake_s *handshake);
size_t ccrsa_block_size(ccrsa_pub_ctx_t key);
char *xpc_connection_copy_invalidation_reason(xpc_connection_t connection);
void *xpc_array_get_pointer(xpc_object_t array, size_t index);
void xpc_array_set_pointer(xpc_object_t array, size_t index, void *value);
void xpc_dictionary_get_audit_token(xpc_object_t dictionary, audit_token_t *token);
#ifdef __cplusplus
}
#endif

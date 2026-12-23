/* SPDX-License-Identifier: BSD-2-Clause
 * fileop: a client of com.apple.secinitd.fileoperations (the request of Apple's sandboxed installers: set attributes of a file) with an authorization made by Apple's real Security.framework
 * (AuthorizationCreate, AuthorizationMakeExternalForm: authd).  Prints the reply, one line per key.  Usage: fileop TARGET MODE [allow]   (type 3, NSFilePosixPermissions MODE).  With allow (root only) the right com.apple.app-sandbox.set-attributes is first set to the rule
 * "allow" with AuthorizationRightSet and put back to its rule (authenticate-admin-nonshared) at the end: the success path without an administrator's password (the password path needs PAM/OpenDirectory).
 * Needs the entitlement com.apple.developer.security.privileged-file-operations (the caller is checked from the signature of the program: sign it with iso/tools/pcodesign.py). */
#include <Security/Authorization.h>
#include <Security/AuthorizationDB.h>
#include <xpc/xpc.h>
#include <dispatch/dispatch.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
	if (argc < 3) { fprintf(stderr, "usage: fileop TARGET MODE\n"); return 2; }
	AuthorizationRef ref = NULL; AuthorizationExternalForm ext;
	OSStatus s = AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment, kAuthorizationFlagDefaults, &ref);
	printf("AuthorizationCreate %d\n", (int)s);
	if (s == 0) s = AuthorizationMakeExternalForm(ref, &ext);
	printf("MakeExternalForm %d\n", (int)s);
	if (s) return 1;
	const char *right = "com.apple.app-sandbox.set-attributes";
	int allow = argc > 3 && !strcmp(argv[3], "allow");
	if (allow) printf("RightSet allow %d\n", (int)AuthorizationRightSet(ref, right, CFSTR("allow"), CFSTR("fileop test"), NULL, NULL));
	xpc_connection_t c = xpc_connection_create_mach_service("com.apple.secinitd.fileoperations", NULL, 0);
	xpc_connection_set_event_handler(c, ^(xpc_object_t e) { (void)e; });
	xpc_connection_resume(c);
	xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_uint64(m, "SECINITD_MESSAGE_TYPE_KEY", 3);
	xpc_dictionary_set_data(m, "FILEOP_REQUEST_AUTHORIZATION", ext.bytes, sizeof ext.bytes);
	xpc_dictionary_set_string(m, "FILEOP_REQUEST_TARGET", argv[1]);
	xpc_object_t a = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_uint64(a, "NSFilePosixPermissions", strtoul(argv[2], NULL, 8));
	xpc_dictionary_set_value(m, "FILEOP_REQUEST_ATTRIBUTES", a);
	xpc_object_t r = xpc_connection_send_message_with_reply_sync(c, m);
	if (xpc_get_type(r) != XPC_TYPE_DICTIONARY) { printf("reply: not a dictionary (%s)\n", xpc_dictionary_get_string(r, XPC_ERROR_KEY_DESCRIPTION) ?: "?"); return 1; }
	printf("FILEOP_REPLY_OSSTATUS %lld\n", (long long)xpc_dictionary_get_int64(r, "FILEOP_REPLY_OSSTATUS"));
	printf("SECINITD_MESSAGE_TYPE_KEY %llu\n", (unsigned long long)xpc_dictionary_get_uint64(r, "SECINITD_MESSAGE_TYPE_KEY"));
	printf("SECINITD_REPLY_FAILURE_CODE %llu\n", (unsigned long long)xpc_dictionary_get_uint64(r, "SECINITD_REPLY_FAILURE_CODE"));
	const char *why = xpc_dictionary_get_string(r, "SECINITD_REPLY_MESSAGE_FAILURE_REASON");
	if (why) printf("SECINITD_REPLY_MESSAGE_FAILURE_REASON %s\n", why);
	if (allow) printf("RightSet restore %d\n", (int)AuthorizationRightSet(ref, right, CFSTR("authenticate-admin-nonshared"), CFSTR("Authorize an app-sandboxed application to change permissions on a privileged file."), NULL, NULL));
	AuthorizationFree(ref, kAuthorizationFlagDefaults);
	return 0;
}

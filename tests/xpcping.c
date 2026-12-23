/* xpcping SERVICE [uid]: one XPC dictionary with an unknown operation to a Mach service; prints what comes back (the reply, or the connection error). */
#include <xpc/xpc.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv) {
	if (argc < 2) return 2;
	xpc_connection_t c = xpc_connection_create_mach_service(argv[1], NULL, 0);
	xpc_connection_set_event_handler(c, ^(xpc_object_t e) { printf("event: %s\n", xpc_get_type(e) == XPC_TYPE_ERROR ? xpc_dictionary_get_string(e, XPC_ERROR_KEY_DESCRIPTION) : "message"); });
	xpc_connection_resume(c);
	xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_uint64(m, "operation", 9999);
	xpc_object_t r = xpc_connection_send_message_with_reply_sync(c, m);
	if (xpc_get_type(r) == XPC_TYPE_ERROR) printf("error: %s\n", xpc_dictionary_get_string(r, XPC_ERROR_KEY_DESCRIPTION));
	else { char *d = xpc_copy_description(r); printf("reply: %s\n", d); free(d); }
	return 0;
}

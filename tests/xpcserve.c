/* xpcserve SERVICE: a listener on a Mach service that answers every dictionary with {"answer": 1} (a stand-in for a daemon, to tell a launchd or libxpc problem from a daemon's own). */
#include <xpc/xpc.h>
#include <dispatch/dispatch.h>
#include <stdio.h>
int main(int argc, char **argv) {
	if (argc < 2) return 2;
	xpc_connection_t l = xpc_connection_create_mach_service(argv[1], NULL, XPC_CONNECTION_MACH_SERVICE_LISTENER);
	xpc_connection_set_event_handler(l, ^(xpc_object_t c) {
		if (xpc_get_type(c) != XPC_TYPE_CONNECTION) { fprintf(stderr, "listener event: %s\n", xpc_get_type(c) == XPC_TYPE_ERROR ? xpc_dictionary_get_string(c, XPC_ERROR_KEY_DESCRIPTION) : "?"); return; }
		fprintf(stderr, "connection\n");
		xpc_connection_set_event_handler(c, ^(xpc_object_t e) {
			if (xpc_get_type(e) == XPC_TYPE_DICTIONARY) { fprintf(stderr, "message\n"); xpc_object_t r = xpc_dictionary_create_reply(e); xpc_dictionary_set_int64(r, "answer", 1); xpc_connection_send_message(c, r); }
		});
		xpc_connection_resume(c);
	});
	xpc_connection_resume(l);
	fprintf(stderr, "serving %s\n", argv[1]);
	dispatch_main();
}

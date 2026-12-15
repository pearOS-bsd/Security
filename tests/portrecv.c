/* A receive loop on a checked-in Mach service, and a client for it: finds out whether a daemon run as a user (launchd UserName) gets its messages.
 *   portrecv serve NAME     check in NAME, print ids and the port name, receive for 20 s
 *   portrecv send NAME      look NAME up, send one message, wait for the reply (5 s) */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <mach/mach.h>
extern kern_return_t bootstrap_check_in(mach_port_t, const char *, mach_port_t *);
extern kern_return_t bootstrap_look_up(mach_port_t, const char *, mach_port_t *);
extern kern_return_t mach_port_allocate(ipc_space_t, mach_port_right_t, mach_port_name_t *);
typedef struct { mach_msg_header_t h; char body[64]; } msg_t;
typedef struct { mach_msg_header_t h; char body[64]; mach_msg_trailer_t t; } rmsg_t;
int main(int argc, char **argv) {
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc < 3) return 2;
	mach_port_t bs; task_get_bootstrap_port(mach_task_self(), &bs);
	if (!strcmp(argv[1], "serve")) {
		mach_port_t p = MACH_PORT_NULL;
		kern_return_t kr = bootstrap_check_in(bs, argv[2], &p);
		printf("serve: uid %d euid %d pid %d bootstrap 0x%x check_in kr %d port 0x%x\n", getuid(), geteuid(), getpid(), bs, kr, p);
		for (int i = 0; i < 20; i++) {
			rmsg_t m; memset(&m, 0, sizeof m);
			kr = mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, p, 1000, MACH_PORT_NULL);
			if (kr == MACH_RCV_TIMED_OUT) continue;
			printf("serve: received kr %d id %d body '%s' reply port 0x%x\n", kr, m.h.msgh_id, m.body, m.h.msgh_remote_port);
			if (m.h.msgh_remote_port) {
				msg_t r; memset(&r, 0, sizeof r);
				r.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0); r.h.msgh_size = sizeof r; r.h.msgh_remote_port = m.h.msgh_remote_port; r.h.msgh_id = 200;
				strcpy(r.body, "pong");
				printf("serve: reply kr %d\n", mach_msg(&r.h, MACH_SEND_MSG, sizeof r, 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL));
			}
			return 0;
		}
		printf("serve: nothing received\n"); return 1;
	}
	mach_port_t svc = MACH_PORT_NULL, rp;
	kern_return_t kr = bootstrap_look_up(bs, argv[2], &svc);
	printf("send: uid %d bootstrap 0x%x look_up kr %d port 0x%x\n", getuid(), bs, kr, svc);
	if (kr) return 1;
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &rp);
	rmsg_t m; memset(&m, 0, sizeof m);
	m.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE); m.h.msgh_size = sizeof(msg_t); m.h.msgh_remote_port = svc; m.h.msgh_local_port = rp; m.h.msgh_id = 100;
	strcpy(m.body, "ping");
	kr = mach_msg(&m.h, MACH_SEND_MSG | MACH_RCV_MSG | MACH_RCV_TIMEOUT, sizeof(msg_t), sizeof m, rp, 5000, MACH_PORT_NULL);
	printf("send: mach_msg kr 0x%x (%s) reply '%s'\n", kr, kr == 0 ? "ok" : kr == MACH_RCV_TIMED_OUT ? "timed out" : "error", kr == 0 ? m.body : "");
	return kr != 0;
}

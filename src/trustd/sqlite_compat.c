/*
 * SQLite of the Mac (the one in the shared cache) waits for the write lock of a WAL database with fcntl(F_OFD_SETLKWTIMEOUT).  A darwinator without that
 * command (before fix/fcntl-ofd-timeout) answers EINVAL, and the second BEGIN EXCLUSIVE of a connection is "database is locked" for ever: that was the "busy"
 * Valid database, OCSP cache and keychain.  Until the kernel module of the image has the command, this program does the wait itself: the same fcntl, polled.
 * Where the kernel has the command nothing changes (the call is forwarded first).
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <errno.h>
#include <fcntl.h>
#include <sqlite3.h>
#include <stdarg.h>
#include <time.h>
#include <unistd.h>

struct pear_flocktimeout { struct flock fl; struct timespec timeout; };

static int pear_sqlite_fcntl(int fd, int cmd, ...) {
	va_list ap;
	va_start(ap, cmd);
	void *arg = va_arg(ap, void *);
	va_end(ap);
	int r = fcntl(fd, cmd, arg);
	if (r == -1 && errno == EINVAL && cmd == 93 /* F_OFD_SETLKWTIMEOUT */) {
		struct pear_flocktimeout *ft = arg;
		long ms = ft->timeout.tv_sec * 1000 + ft->timeout.tv_nsec / 1000000;
		for (long i = 0; i <= ms; i++) {
			r = fcntl(fd, 90 /* F_OFD_SETLK */, &ft->fl);
			if (r == 0 || (errno != EAGAIN && errno != EACCES)) return r;
			usleep(1000);
		}
		errno = EAGAIN;
		return -1;
	}
	return r;
}

__attribute__((constructor)) static void pear_sqlite_compat(void) {
	sqlite3_vfs *v = sqlite3_vfs_find(NULL);
	if (v && v->xSetSystemCall) v->xSetSystemCall(v, "fcntl", (sqlite3_syscall_ptr)pear_sqlite_fcntl);
}

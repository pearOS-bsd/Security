/* sqlbusy [-l] [-t]: the open sequence of SecDb (open, auto_vacuum + VACUUM, WAL, busy timeout) and then two exclusive transactions, with the system's sqlite. */
#include <sqlite3.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/mman.h>
#include <stdarg.h>

static int tflock(int fd, int op) { int r = flock(fd, op), e = errno; printf("    flock(fd %d, %d) -> %d errno %d\n", fd, op, r, r ? e : 0); errno = e; return r; }
static int tfstatfs(int fd, struct statfs *s) { int r = fstatfs(fd, s); printf("    fstatfs(fd %d) -> %d type '%s' flags 0x%x\n", fd, r, r ? "" : s->f_fstypename, r ? 0 : (unsigned)s->f_flags); return r; }
static int tstatfs(const char *p, struct statfs *s) { int r = statfs(p, s); printf("    statfs(%s) -> %d type '%s'\n", p, r, r ? "" : s->f_fstypename); return r; }
static void *tmmap(void *a, size_t l, int pr, int fl, int fd, off_t o) { void *r = mmap(a, l, pr, fl, fd, o); printf("    mmap(len %zu, prot %d, flags 0x%x, fd %d, off %lld) -> %p\n", l, pr, fl, fd, (long long)o, r); return r; }
/* the system's sqlite calls fcntl through its VFS table: put a printing one in it (-t) */
static int shim;
static int tfcntl(int fd, int cmd, ...) {
	va_list ap; va_start(ap, cmd); void *arg = va_arg(ap, void *); va_end(ap);
	if (shim && cmd == 93) {	/* F_OFD_SETLKWTIMEOUT: poll */
		struct { struct flock fl; struct timespec ts; } *ft = arg;
		for (int i = 0; i < 2000; i++) { int r = fcntl(fd, 90, &ft->fl); if (r == 0 || errno != EAGAIN) return r; usleep(1000); }
		errno = EAGAIN; return -1;
	}
	int r = fcntl(fd, cmd, arg), e = errno;
	if (cmd == F_SETLK || cmd == F_GETLK || cmd == F_SETLKW) {
		struct flock *f = arg;
		printf("    fcntl(fd %d, cmd %d, type %d start %lld len %lld) -> %d errno %d\n", fd, cmd, f->l_type, (long long)f->l_start, (long long)f->l_len, r, r ? e : 0);
	}
	else printf("    fcntl(fd %d, cmd %d, arg %p) -> %d\n", fd, cmd, arg, r);
	errno = e;
	return r;
}

static void lg(void *u, int c, const char *m) { printf("  [log %d] %s\n", c, m); }
static int x(sqlite3 *d, const char *s) {
	char *e = 0;
	int r = sqlite3_exec(d, s, 0, 0, &e);
	printf("%-40s -> %d %s\n", s, r, e ? e : "");
	if (r) printf("  extended code %d\n", sqlite3_extended_errcode(d));
	return r;
}
static void *rd(void *a) {
	sqlite3 *r;
	sqlite3_open_v2("sb.db", &r, SQLITE_OPEN_READONLY, NULL);
	x(r, "SELECT count(*) FROM t");
	sqlite3_close(r);
	return a;
}
int main(int argc, char **argv) {
	sqlite3 *d;
	sqlite3_config(SQLITE_CONFIG_LOG, lg, NULL);
	int vac = 1, trace = 0;
	const char *vfs = NULL;
	for (int i = 1; i < argc; i++) { if (!strcmp(argv[i], "-v") && i + 1 < argc) vfs = argv[++i]; if (!strcmp(argv[i], "-n")) vac = 0; if (!strcmp(argv[i], "-t")) trace = 1; if (!strcmp(argv[i], "-s")) { trace = 1; shim = 1; } }
	for (sqlite3_vfs *v = sqlite3_vfs_find(NULL); v; v = v->pNext) { printf("vfs %s%s\n", v->zName, v == sqlite3_vfs_find(NULL) ? " (default)" : ""); }
	if (trace) { sqlite3_vfs *v = sqlite3_vfs_find("unix"); for (const char *n = v->xNextSystemCall(v, NULL); n; n = v->xNextSystemCall(v, n)) printf("%s ", n); printf("\n");
		printf("xSetSystemCall -> %d\n", v->xSetSystemCall(v, "fcntl", (sqlite3_syscall_ptr)tfcntl));
		v->xSetSystemCall(v, "flock", (sqlite3_syscall_ptr)tflock); v->xSetSystemCall(v, "fstatfs", (sqlite3_syscall_ptr)tfstatfs);
		v->xSetSystemCall(v, "statfs", (sqlite3_syscall_ptr)tstatfs); v->xSetSystemCall(v, "mmap", (sqlite3_syscall_ptr)tmmap); }
	unlink("sb.db"); unlink("sb.db-wal"); unlink("sb.db-shm");
	printf("sqlite %s\n", sqlite3_libversion());
	sqlite3_open_v2("sb.db", &d, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, vfs);
	if (vac) { x(d, "PRAGMA auto_vacuum = incremental"); x(d, "VACUUM"); }
	x(d, "PRAGMA journal_mode = WAL");
	sqlite3_busy_timeout(d, 2000);
	x(d, "BEGIN EXCLUSIVE"); x(d, "CREATE TABLE t(a)"); x(d, "COMMIT");
	x(d, "BEGIN EXCLUSIVE"); x(d, "INSERT INTO t VALUES(1)"); x(d, "COMMIT");
	pthread_t th;
	pthread_create(&th, 0, rd, 0); pthread_join(th, 0);
	x(d, "BEGIN EXCLUSIVE"); x(d, "INSERT INTO t VALUES(2)"); x(d, "COMMIT");
	return 0;
}

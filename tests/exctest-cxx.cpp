// SPDX-License-Identifier: BSD-2-Clause
// C++ exceptions under darwinator: exctest-cxx catch | uncaught  (libc++abi of the Mac's shared cache).  No C++ library headers: the language only.
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <signal.h>
#include <unistd.h>
extern "C" { int backtrace(void **, int); void backtrace_symbols_fd(void *const *, int, int); }
#include <pthread.h>
static void bt(int sig) { void *f[40]; int n = backtrace(f, 40); dprintf(2, "exctest-cxx: signal %d\n", sig); backtrace_symbols_fd(f, n, 2); _exit(128 + sig); }
static void *thr(void *a) { try { throw 5; } catch (int e) { printf("caught in thread %d\n", e); } return NULL; }
int main(int argc, char **argv) {
	struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_handler = bt; sigaction(SIGBUS, &sa, NULL); sigaction(SIGSEGV, &sa, NULL); sigaction(SIGABRT, &sa, NULL);
	const char *m = argc > 1 ? argv[1] : "catch";
	if (!strcmp(m, "catch")) { try { throw 42; } catch (int e) { printf("caught %d\n", e); return 0; } }
	if (!strcmp(m, "uncaught")) { throw 7; }
	if (!strcmp(m, "thread-catch")) { pthread_t t; pthread_create(&t, NULL, thr, NULL); pthread_join(t, NULL); return 0; }
	return 1;
}

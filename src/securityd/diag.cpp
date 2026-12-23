// SPDX-License-Identifier: BSD-2-Clause
// Diagnostics for the pearOS build of securityd: with PEAROS_SECDIAG set in the environment, every C++ exception that is thrown prints a stack trace
// (the build has no debugger on the target).  Without the variable it forwards to the real __cxa_throw unchanged.
#include <cstdio>
#include <initializer_list>
#include <cstdlib>
#include <dlfcn.h>
extern "C" {
#include <execinfo.h>
}
#include <typeinfo>
#include <signal.h>
#include <unistd.h>

extern "C" void __cxa_throw(void *obj, std::type_info *tinfo, void (*dest)(void *))
{
	static bool diag = getenv("PEAROS_SECDIAG") != nullptr;
	if (diag) {
		void *frames[40];
		int n = backtrace(frames, 40);
		dprintf(2, "exception %s thrown:\n", tinfo->name());
		backtrace_symbols_fd(frames, n, 2);
	}
	typedef void (*thrower)(void *, std::type_info *, void (*)(void *));
	static thrower real = (thrower)dlsym(RTLD_NEXT, "__cxa_throw");
	real(obj, tinfo, dest);
	abort();
}

// A fatal signal prints the stack as well (the target has no debugger and writes no core file).
static void fatal(int sig, siginfo_t *info, void *)
{
	void *frames[40];
	int n = backtrace(frames, 40);
	dprintf(2, "fatal signal %d at address %p:\n", sig, info ? info->si_addr : nullptr);
	backtrace_symbols_fd(frames, n, 2);
	_exit(128 + sig);
}

__attribute__((constructor)) static void installFatalHandlers()
{
	if (!getenv("PEAROS_SECDIAG")) return;
	struct sigaction sa = {};
	sa.sa_sigaction = fatal;
	sa.sa_flags = SA_SIGINFO;
	for (int sig : { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT }) sigaction(sig, &sa, nullptr);
}

// SPDX-License-Identifier: BSD-2-Clause
// DYLD_INSERT_LIBRARIES=throwtrace.dylib: prints a stack trace to stderr for every C++ exception that a process throws (also inside the frameworks of the
// shared cache).  Used to find where a call of the legacy keychain API fails; no debugger on the target.
#include <cstdio>
#include <typeinfo>
#include <unistd.h>
extern "C" {
#include <execinfo.h>
void __cxa_throw(void *, std::type_info *, void (*)(void *));
}
extern "C" void pear_throw(void *obj, std::type_info *tinfo, void (*dest)(void *))
{
	void *frames[40];
	int n = backtrace(frames, 40);
	dprintf(2, "[throwtrace %d] exception %s\n", getpid(), tinfo->name());
	backtrace_symbols_fd(frames, n, 2);
	__cxa_throw(obj, tinfo, dest);
}
struct interpose_t { const void *replacement; const void *replacee; };
__attribute__((used)) static const interpose_t interposers[] __attribute__((section("__DATA,__interpose"))) = { { (const void *)pear_throw, (const void *)__cxa_throw } };

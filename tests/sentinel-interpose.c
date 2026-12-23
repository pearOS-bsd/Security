/* SPDX-License-Identifier: BSD-2-Clause
 * Test aid, not part of the image: answers sysctlbyname("security.mac.sandbox.sentinel") in a process that loads this library with DYLD_INSERT_LIBRARIES.
 * macOS's Sandbox policy makes that string once per boot (".sb-" and eight hex digits) and libsystem_sandbox's _amkrtemp() needs it for every atomic file write (the file
 * keychain code of Security.framework: AtomicTempFile).  darwinator answers it itself on its branch feat/sandbox-sentinel (not merged; a lab VM whose module is a build
 * without that branch needs this).  The value derives from the boot time, so it is the same in every process of one boot. */
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/sysctl.h>

static int pear_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen)
{
	if (name && !strcmp(name, "security.mac.sandbox.sentinel") && !newp) {
		struct timeval bt; size_t l = sizeof bt; char v[16];
		if (sysctlbyname("kern.boottime", &bt, &l, NULL, 0) != 0) bt.tv_sec = 0, bt.tv_usec = 0;
		unsigned h = (unsigned)bt.tv_sec * 2654435761u ^ (unsigned)bt.tv_usec;
		snprintf(v, sizeof v, ".sb-%08x", h);
		size_t n = strlen(v) + 1;
		if (!oldp) { if (oldlenp) *oldlenp = n; return 0; }
		if (!oldlenp || *oldlenp < n) { errno = ENOMEM; return -1; }
		memcpy(oldp, v, n); *oldlenp = n;
		return 0;
	}
	return sysctlbyname(name, oldp, oldlenp, newp, newlen);
}
__attribute__((used)) static const struct { const void *replacement, *replacee; } interposers[] __attribute__((section("__DATA,__interpose"))) = { { (const void *)pear_sysctlbyname, (const void *)sysctlbyname } };

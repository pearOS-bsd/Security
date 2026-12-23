// SPDX-License-Identifier: BSD-2-Clause
// Two small calls of the closed part of Security.framework / the sec/ipc sources that securityd makes.
#include <objc/message.h>
#include <objc/runtime.h>
#include <stdbool.h>
#include <string.h>

// Apple's sec/ipc/util.m: [NSError _setFileNameLocalizationEnabled:NO], so that securityd's error text does not look up localised file names.
// Same call through the Objective-C runtime (util.m needs the private Foundation header).
void DisableLocalization(void)
{
	Class c = objc_getClass("NSError");
	SEL s = sel_registerName("_setFileNameLocalizationEnabled:");
	if (c && class_getClassMethod(c, s)) ((void (*)(Class, SEL, bool))objc_msgSend)(c, s, false);
}

// Apple's SecCoreAnalytics.m reports to CoreAnalytics (AnalyticsSendEvent).  pearOS has no CoreAnalytics service: the report is dropped.
void SecCoreAnalyticsSendLegacyKeychainUIEvent(const char *dialogType, const char *clientPath)
{
	(void)dialogType; (void)clientPath;
}

// Apple's keychainstasherinterface.m talks to the keychain stasher agent (a per-user NSXPC service, com.apple.security.KeychainStasher; src/stasher).  Built with
// build-stasher.sh, that file is linked and these two are not used.  Without it (no agent in the build) they answer errSecIO (-36), what Apple's code returns when the
// agent cannot be reached (its XPC error handler).
#include <stddef.h>
#include <sys/types.h>
__attribute__((weak)) int stashKeyWithStashAgent(uid_t client, const void *keybytes, size_t keylen) { (void)client; (void)keybytes; (void)keylen; return -36; }
__attribute__((weak)) int loadKeyFromStashAgent(uid_t client, void **keybytes, size_t *keylen) { (void)client; (void)keybytes; (void)keylen; return -36; }

// getppid() as launchd's child sees it (securityd/compat/pearos_ppid.h): 1 when the parent process is named launchd, as on macOS where launchd is process 1.
#include <unistd.h>
extern int proc_name(int pid, void *buffer, unsigned int buffersize);
pid_t pearos_getppid(void)
{
	pid_t pp = getppid();
	char name[64] = "";
	if (pp > 1 && proc_name(pp, name, sizeof name) > 0 && !strncmp(name, "launchd", 7)) return 1;
	return pp;
}

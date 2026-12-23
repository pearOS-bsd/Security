// SPDX-License-Identifier: BSD-2-Clause
// Two small calls of the closed part of Security.framework / the sec/ipc sources that securityd makes.
#include <objc/message.h>
#include <objc/runtime.h>
#include <stdbool.h>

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

// Apple's keychainstasherinterface.m talks to the keychain stasher agent (a per-user NSXPC service, com.apple.security.keychainstasherd).  That agent does not
// exist on pearOS; Apple's code answers errSecIO (-36) when the agent cannot be reached (its XPC error handler), and so do these two.
#include <stddef.h>
#include <sys/types.h>
int stashKeyWithStashAgent(uid_t client, const void *keybytes, size_t keylen) { (void)client; (void)keybytes; (void)keylen; return -36; }
int loadKeyFromStashAgent(uid_t client, void **keybytes, size_t *keylen) { (void)client; (void)keybytes; (void)keylen; return -36; }

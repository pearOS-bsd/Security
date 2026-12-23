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

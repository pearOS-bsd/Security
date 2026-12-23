/* SPDX-License-Identifier: BSD-2-Clause
 * authtest: Apple's real Authorization client API (Security.framework) against an authd, printing one line per call.  The same source is built on the Mac VM and on pearOS and the
 * output is compared (tests/authd/compare.sh).  Usage: authtest [right]    (default right: system.preferences; "-" skips the interactive checks)
 * A right that needs a user answer is asked with kAuthorizationFlagExtendRights only (no InteractionAllowed): authd answers errAuthorizationInteractionNotAllowed (-60007) without a UI. */
#include <Security/Authorization.h>
#include <Security/AuthorizationDB.h>
#include <Security/AuthorizationTags.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void show(const char *what, OSStatus s) { printf("%-44s %d\n", what, (int)s); fflush(stdout); }

static void dictkeys(const char *what, CFDictionaryRef d) {
	if (!d) { printf("%-44s (null)\n", what); return; }
	CFIndex n = CFDictionaryGetCount(d); const void *k[64], *v[64]; if (n > 64) n = 64;
	CFDictionaryGetKeysAndValues(d, k, v);
	char line[512] = ""; /* sorted by key name for a stable comparison */
	CFStringRef names[64]; for (CFIndex i = 0; i < n; i++) names[i] = k[i];
	for (CFIndex i = 0; i < n; i++) for (CFIndex j = i + 1; j < n; j++) if (CFStringCompare(names[j], names[i], 0) == kCFCompareLessThan) { CFStringRef t = names[i]; names[i] = names[j]; names[j] = t; }
	for (CFIndex i = 0; i < n; i++) { char b[96]; CFStringGetCString(names[i], b, sizeof b, kCFStringEncodingUTF8); if (strlen(line) + strlen(b) + 2 < sizeof line) { strcat(line, b); strcat(line, " "); } }
	printf("%-44s %s\n", what, line);
}

int main(int argc, char **argv) {
	const char *right = argc > 1 ? argv[1] : "system.preferences";
	AuthorizationRef ref = NULL;
	OSStatus s = AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment, kAuthorizationFlagDefaults, &ref);
	show("AuthorizationCreate", s);
	if (s || !ref) return 1;
	/* an authorization with no UI: rights that need an answer */
	AuthorizationItem item = { right, 0, NULL, 0 };
	AuthorizationRights rights = { 1, &item };
	AuthorizationRights *out = NULL;
	if (strcmp(right, "-")) {
		s = AuthorizationCopyRights(ref, &rights, kAuthorizationEmptyEnvironment, kAuthorizationFlagExtendRights, &out);
		show("CopyRights ExtendRights (no interaction)", s);
		if (out) { printf("%-44s %u\n", "  granted rights", (unsigned)out->count); AuthorizationFreeItemSet(out); out = NULL; }
		s = AuthorizationCopyRights(ref, &rights, kAuthorizationEmptyEnvironment, kAuthorizationFlagExtendRights | kAuthorizationFlagPreAuthorize, &out);
		show("CopyRights ExtendRights|PreAuthorize", s);
		if (out) AuthorizationFreeItemSet(out); out = NULL;
	}
	/* a right the database allows without a question */
	AuthorizationItem allow = { "system.privilege.taskport.debug", 0, NULL, 0 }; (void)allow;
	AuthorizationItem none = { "com.pearos.authtest.unknown", 0, NULL, 0 };
	AuthorizationRights nr = { 1, &none };
	s = AuthorizationCopyRights(ref, &nr, kAuthorizationEmptyEnvironment, kAuthorizationFlagExtendRights, &out);
	show("CopyRights unknown right (no interaction)", s); if (out) AuthorizationFreeItemSet(out); out = NULL;
	s = AuthorizationCopyRights(ref, &nr, kAuthorizationEmptyEnvironment, kAuthorizationFlagDefaults, &out);
	show("CopyRights unknown right (defaults)", s); if (out) AuthorizationFreeItemSet(out); out = NULL;
	/* the rights database */
	CFDictionaryRef d = NULL;
	s = AuthorizationRightGet("system.preferences", &d); show("RightGet system.preferences", s); dictkeys("  keys", d); if (d) CFRelease(d); d = NULL;
	s = AuthorizationRightGet("system.privilege.admin", &d); show("RightGet system.privilege.admin", s); dictkeys("  keys", d); if (d) CFRelease(d); d = NULL;
	s = AuthorizationRightGet("com.pearos.authtest.right", &d); show("RightGet com.pearos.authtest.right (new)", s); if (d) CFRelease(d); d = NULL;
	s = AuthorizationRightSet(ref, "com.pearos.authtest.right", CFSTR(kAuthorizationRuleClassAllow), CFSTR("authtest right"), NULL, NULL);
	show("RightSet allow (not as root: needs a right)", s);
	s = AuthorizationRightGet("com.pearos.authtest.right", &d); show("RightGet com.pearos.authtest.right (after set)", s); dictkeys("  keys", d); if (d) CFRelease(d); d = NULL;
	AuthorizationItem mine = { "com.pearos.authtest.right", 0, NULL, 0 };
	AuthorizationRights mr = { 1, &mine };
	s = AuthorizationCopyRights(ref, &mr, kAuthorizationEmptyEnvironment, kAuthorizationFlagExtendRights, &out);
	show("CopyRights the allow right", s); if (out) { printf("%-44s %u\n", "  granted rights", (unsigned)out->count); AuthorizationFreeItemSet(out); } out = NULL;
	s = AuthorizationRightRemove(ref, "com.pearos.authtest.right"); show("RightRemove", s);
	s = AuthorizationRightGet("com.pearos.authtest.right", &d); show("RightGet after remove", s); if (d) CFRelease(d); d = NULL;
	/* external form and info */
	AuthorizationExternalForm ext;
	s = AuthorizationMakeExternalForm(ref, &ext); show("MakeExternalForm", s);
	AuthorizationRef ref2 = NULL;
	s = AuthorizationCreateFromExternalForm(&ext, &ref2); show("CreateFromExternalForm", s);
	AuthorizationItemSet *info = NULL;
	s = AuthorizationCopyInfo(ref, NULL, &info); show("CopyInfo", s); if (info) AuthorizationFreeItemSet(info);
	if (ref2) show("Free (from external form)", AuthorizationFree(ref2, kAuthorizationFlagDefaults));
	s = AuthorizationFree(ref, kAuthorizationFlagDestroyRights); show("Free", s);
	return 0;
}

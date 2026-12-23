/* SPDX-License-Identifier: BSD-2-Clause
 * authcred: AuthorizationCopyRights with the credentials of an administrator in the environment (kAuthorizationEnvironmentUsername / Password), so that authd needs no
 * SecurityAgent: what an installer does that has the password.  The same source runs on the Mac VM and on pearOS (output compared).  Usage: authcred USER PASSWORD [right] */
#include <Security/Authorization.h>
#include <Security/AuthorizationTags.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdio.h>
#include <string.h>

static OSStatus try(AuthorizationRef ref, const char *right, const char *user, const char *pass, AuthorizationFlags flags) {
	AuthorizationItem it = { right, 0, NULL, 0 }; AuthorizationRights rights = { 1, &it };
	AuthorizationItem env[2] = { { kAuthorizationEnvironmentUsername, user ? strlen(user) : 0, (void *)user, 0 }, { kAuthorizationEnvironmentPassword, pass ? strlen(pass) : 0, (void *)pass, 0 } };
	AuthorizationEnvironment e = { 2, env };
	AuthorizationRights *out = NULL;
	OSStatus s = AuthorizationCopyRights(ref, &rights, user ? &e : kAuthorizationEmptyEnvironment, flags, &out);
	if (out) AuthorizationFreeItemSet(out);
	return s;
}

int main(int argc, char **argv) {
	if (argc < 3) return 2;
	const char *right = argc > 3 ? argv[3] : "com.apple.app-sandbox.set-attributes";
	AuthorizationFlags f = kAuthorizationFlagExtendRights | kAuthorizationFlagInteractionAllowed;
	AuthorizationRef ref = NULL; OSStatus s = AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment, kAuthorizationFlagDefaults, &ref);
	printf("%-46s %d\n", "AuthorizationCreate", (int)s);
	if (s) return 1;
	printf("%-46s %d\n", "CopyRights, no credentials, no interaction", (int)try(ref, right, NULL, NULL, kAuthorizationFlagExtendRights));
	printf("%-46s %d\n", "CopyRights, wrong password", (int)try(ref, right, argv[1], "not-the-password", f));
	printf("%-46s %d\n", "CopyRights, the password", (int)try(ref, right, argv[1], argv[2], f));
	/* the authorization now holds the right: a second ask without credentials and without interaction (what secinitd does with the external form) */
	printf("%-46s %d\n", "CopyRights again, no credentials, no interaction", (int)try(ref, right, NULL, NULL, kAuthorizationFlagExtendRights));
	AuthorizationExternalForm ext; AuthorizationRef r2 = NULL;
	AuthorizationMakeExternalForm(ref, &ext); AuthorizationCreateFromExternalForm(&ext, &r2);
	printf("%-46s %d\n", "CopyRights from the external form, no interaction", (int)try(r2, right, NULL, NULL, kAuthorizationFlagExtendRights));
	AuthorizationFree(ref, kAuthorizationFlagDestroyRights);
	return 0;
}

/* kcfull SCENARIO [PATH]: more of the legacy file keychain API (SecKeychain*, talks to com.apple.SecurityServer), as one line per fact.  The same program runs on macOS (its
 * securityd) and on pearOS (ours) and the outputs are compared (tests/kcfull.expected).  Nothing here changes the user's preferences: only private keychain files are made.
 *   domains     default / login / system keychain and the search lists of the domains (names only)
 *   acl PATH [OTHER]  an item with an access object (trusted: this program): the ACL entries, the secret read by this program, and by a copy of it (another path: the prompt, which
 *               needs a SecurityAgent; without a user session securityd answers errSecInteractionNotAllowed)
 *   concurrent  8 processes add 5 items each to one keychain and read them back
 *   system      the system keychain: status, lookup
 *   login PW    SecKeychainLogin(PW) as loginwindow does for an account without a login keychain, then the login and default keychains (changes the account's preferences:
 *               run it only for a test account)
 * SPDX-License-Identifier: BSD-2-Clause */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <Security/SecAccess.h>
#include <Security/SecTrustedApplication.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <libgen.h>
#include <sys/wait.h>
#include <sys/stat.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#ifndef VARIANT
#define VARIANT "a"
#endif
const char kcfull_variant[] = "kcfull variant " VARIANT;	/* the second program of the acl scenario (kcfull-b) differs in this string: its own code signature */
static const char *PW = "kcpass";
static void step(const char *name, OSStatus st) { printf("%s: %d\n", name, (int)st); fflush(stdout); }
static void pathof(const char *what, SecKeychainRef kc, OSStatus st) {
	char p[1024]; UInt32 n = sizeof p;
	if (st) { printf("%s: error %d\n", what, (int)st); return; }
	if (!kc) { printf("%s: none\n", what); return; }
	if (SecKeychainGetPath(kc, &n, p)) { printf("%s: no path\n", what); return; }
	p[n] = 0; printf("%s: %s\n", what, basename(p));
}
static void listof(const char *what, SecPreferencesDomain d) {
	CFArrayRef a = NULL; OSStatus st = SecKeychainCopyDomainSearchList(d, &a);
	if (st) { printf("%s: error %d\n", what, (int)st); return; }
	printf("%s: %ld", what, a ? (long)CFArrayGetCount(a) : 0L);
	for (CFIndex i = 0; a && i < CFArrayGetCount(a); i++) { char p[1024]; UInt32 n = sizeof p; if (!SecKeychainGetPath((SecKeychainRef)CFArrayGetValueAtIndex(a, i), &n, p)) { p[n] = 0; printf(" %s", basename(p)); } }
	printf("\n");
}
static int run_domains(void) {
	SecKeychainRef kc = NULL; OSStatus st;
	st = SecKeychainCopyDefault(&kc); pathof("default", kc, st);
	kc = NULL; st = SecKeychainCopyLogin(&kc); pathof("login", kc, st);
	SecPreferencesDomain cur; st = SecKeychainGetPreferenceDomain(&cur); printf("preference domain: %d (status %d)\n", (int)cur, (int)st);
	const struct { const char *n; SecPreferencesDomain d; } doms[] = { { "user", kSecPreferencesDomainUser }, { "system", kSecPreferencesDomainSystem }, { "common", kSecPreferencesDomainCommon } };
	for (int i = 0; i < 3; i++) {
		char w[64]; kc = NULL;
		snprintf(w, sizeof w, "domain %s default", doms[i].n); st = SecKeychainCopyDomainDefault(doms[i].d, &kc); pathof(w, kc, st);
		snprintf(w, sizeof w, "domain %s search list", doms[i].n); listof(w, doms[i].d);
	}
	CFArrayRef sl = NULL; st = SecKeychainCopySearchList(&sl); printf("search list: %ld (status %d)\n", sl ? (long)CFArrayGetCount(sl) : 0L, (int)st);
	return 0;
}
static SecAccessRef make_access(const char *label) {
	SecTrustedApplicationRef me = NULL; SecAccessRef acc = NULL;
	if (SecTrustedApplicationCreateFromPath(NULL, &me)) return NULL;
	CFArrayRef apps = CFArrayCreate(NULL, (const void **)&me, 1, &kCFTypeArrayCallBacks);
	CFStringRef l = CFStringCreateWithCString(NULL, label, kCFStringEncodingUTF8);
	OSStatus st = SecAccessCreate(l, apps, &acc); (void)st;
	return acc;
}
static int add_item(SecKeychainRef kc, const char *acct, const char *secret, SecAccessRef acc, SecKeychainItemRef *out) {
	SecKeychainAttribute at[2] = { { kSecServiceItemAttr, 7, "kcfull1" }, { kSecAccountItemAttr, (UInt32)strlen(acct), (void *)acct } };
	SecKeychainAttributeList al = { 2, at };
	return SecKeychainItemCreateFromContent(kSecGenericPasswordItemClass, &al, (UInt32)strlen(secret), secret, kc, acc, out);
}
static int read_item(SecKeychainRef kc, const char *acct, int show) {
	SecKeychainItemRef it = NULL; UInt32 l = 0; void *d = NULL;
	OSStatus st = SecKeychainFindGenericPassword(kc, 7, "kcfull1", (UInt32)strlen(acct), acct, &l, &d, &it);
	if (show) { printf("read %s: %d", acct, (int)st); if (!st) printf(" value %.*s", (int)l, (char *)d); printf("\n"); fflush(stdout); }
	return (int)st;
}
static int run_acl(const char *path, const char *self, const char *other) {
	SecKeychainRef kc = NULL; OSStatus st; unlink(path);
	st = SecKeychainCreate(path, (UInt32)strlen(PW), PW, false, NULL, &kc); step("create", st); if (st) return 1;
	SecAccessRef acc = make_access("kcfull item");
	SecKeychainItemRef it = NULL; st = add_item(kc, "acl", "s3cret", acc, &it); step("add with access", st);
	CFArrayRef acls = NULL; st = SecAccessCopyACLList(acc, &acls); printf("acl entries: %ld (status %d)\n", acls ? (long)CFArrayGetCount(acls) : 0L, (int)st);
	char lines[8][160]; int nl = 0;	/* the order of the entries differs from run to run: sorted */
	for (CFIndex i = 0; acls && i < CFArrayGetCount(acls) && nl < 8; i++) {
		SecACLRef a = (SecACLRef)CFArrayGetValueAtIndex(acls, i); CFArrayRef apps = NULL; CFStringRef desc = NULL; SecKeychainPromptSelector sel = 0;
		CFArrayRef auths = SecACLCopyAuthorizations(a);
		st = SecACLCopyContents(a, &apps, &desc, &sel);
		snprintf(lines[nl++], sizeof lines[0], "  entry: status %d, authorizations %ld, trusted apps %ld, prompt selector %d", (int)st, auths ? (long)CFArrayGetCount(auths) : 0L, apps ? (long)CFArrayGetCount(apps) : -1L, (int)sel);
	}
	for (int i = 0; i < nl; i++) for (int j = i + 1; j < nl; j++) if (strcmp(lines[i], lines[j]) > 0) { char t[160]; memcpy(t, lines[i], 160); memcpy(lines[i], lines[j], 160); memcpy(lines[j], t, 160); }
	for (int i = 0; i < nl; i++) puts(lines[i]);
	read_item(kc, "acl", 1);
	/* the same program at another path (a copy): its code is not the one the ACL names, so securityd must ask the user (SecurityAgent) */
	char copy[512]; snprintf(copy, sizeof copy, "%s.other", path);
	if (other) snprintf(copy, sizeof copy, "%s", other);		/* a second program (its own signature), else a copy of this one (same signature, other path) */
	else { char cmd[1200]; snprintf(cmd, sizeof cmd, "/bin/cp '%s' '%s'", self, copy); (void)!system(cmd); }
	pid_t p = fork();
	if (p == 0) { execl(copy, copy, "acl-child", path, (char *)NULL); _exit(127); }
	int ws = 0; waitpid(p, &ws, 0); printf("other program exited %d\n", WIFEXITED(ws) ? WEXITSTATUS(ws) : -1);
	if (!other) unlink(copy);
	st = SecKeychainDelete(kc); step("delete", st);
	return 0;
}
static int run_acl_child(const char *path) {
	SecKeychainRef kc = NULL; OSStatus st = SecKeychainOpen(path, &kc); (void)st;
	st = SecKeychainUnlock(kc, (UInt32)strlen(PW), PW, true);
	printf("other: unlock %d\n", (int)st);
	read_item(kc, "acl", 1);
	return 0;
}
static int run_worker(const char *path, int i) {
	SecKeychainRef k = NULL; if (SecKeychainOpen(path, &k)) return 10;
	if (SecKeychainUnlock(k, (UInt32)strlen(PW), PW, true)) return 11;
	for (int j = 0; j < 5; j++) { char a[32]; snprintf(a, sizeof a, "p%d-%d", i, j); SecKeychainItemRef it = NULL; if (add_item(k, a, "v", NULL, &it)) return 12; }
	return 0;
}
static int run_concurrent(const char *path, const char *self) {
	SecKeychainRef kc = NULL; OSStatus st; unlink(path);
	st = SecKeychainCreate(path, (UInt32)strlen(PW), PW, false, NULL, &kc); step("create", st); if (st) return 1;
	enum { N = 8, M = 5 }; pid_t kids[N];
	for (int i = 0; i < N; i++) {	/* fork + exec: a forked copy of a process that has used Security.framework is not safe to continue */
		char num[8]; snprintf(num, sizeof num, "%d", i);
		if ((kids[i] = fork()) == 0) { execl(self, self, "worker", path, num, (char *)NULL); _exit(127); }
	}
	int bad = 0; for (int i = 0; i < N; i++) { int ws = 0; waitpid(kids[i], &ws, 0); if (!WIFEXITED(ws) || WEXITSTATUS(ws)) { bad++; printf("child %d: status %d\n", i, WIFEXITED(ws) ? WEXITSTATUS(ws) : -1); } }
	printf("children failed: %d\n", bad);
	int found = 0;
	for (int i = 0; i < N; i++) for (int j = 0; j < M; j++) { char a[32]; snprintf(a, sizeof a, "p%d-%d", i, j); if (!read_item(kc, a, 0)) found++; }
	printf("items found: %d of %d\n", found, N * M);
	st = SecKeychainDelete(kc); step("delete", st);
	return 0;
}
static int run_login(const char *pw) {	/* what loginwindow does at the first login of an account without a login keychain: SecKeychainLogin(password); then the default and login keychains exist */
	extern OSStatus SecKeychainLogin(UInt32, const void *, UInt32, const void *);	/* SPI: user name, password */
	const char *user = getenv("KCUSER") ? getenv("KCUSER") : "root";
	OSStatus st = SecKeychainLogin((UInt32)strlen(user), user, (UInt32)strlen(pw), pw); step("SecKeychainLogin", st);
	SecKeychainRef kc = NULL;
	st = SecKeychainCopyLogin(&kc); pathof("login", kc, st);
	if (kc) { SecKeychainStatus ks = 0; st = SecKeychainGetStatus(kc, &ks); printf("login status: %d, unlocked bit %d\n", (int)st, !!(ks & kSecUnlockStateStatus)); }
	kc = NULL; st = SecKeychainCopyDefault(&kc); pathof("default", kc, st);
	return 0;
}
static int run_system(void) {
	SecKeychainRef kc = NULL; OSStatus st = SecKeychainCopyDomainDefault(kSecPreferencesDomainSystem, &kc); pathof("system default", kc, st);
	if (kc) {
		SecKeychainStatus ks = 0; st = SecKeychainGetStatus(kc, &ks); printf("system status: %d, unlocked bit %d, readable %d, writable %d\n", (int)st, !!(ks & kSecUnlockStateStatus), !!(ks & kSecReadPermStatus), !!(ks & kSecWritePermStatus));
		UInt32 v = 0; st = SecKeychainGetKeychainVersion(kc, &v); printf("system version: %d (status %d)\n", (int)v, (int)st);
		st = SecKeychainFindGenericPassword(kc, 7, "kcfull1", 4, "none", NULL, NULL, NULL); step("system find (absent)", st);
	}
	return 0;
}
int main(int argc, char **argv) {
	const char *sc = argc > 1 ? argv[1] : "domains", *path = argc > 2 ? argv[2] : "/tmp/pearos-kcfull.keychain";
	if (!strcmp(sc, "domains")) return run_domains();
	if (!strcmp(sc, "acl")) return run_acl(path, argv[0], argc > 3 ? argv[3] : NULL);
	if (!strcmp(sc, "acl-child")) return run_acl_child(path);
	if (!strcmp(sc, "concurrent")) return run_concurrent(path, argv[0]);
	if (!strcmp(sc, "worker")) return run_worker(path, argc > 3 ? atoi(argv[3]) : 0);
	if (!strcmp(sc, "system")) return run_system();
	if (!strcmp(sc, "login")) return run_login(argc > 2 ? argv[2] : "kclogin");
	fprintf(stderr, "kcfull domains|acl|concurrent|system [PATH]\n"); return 2;
}

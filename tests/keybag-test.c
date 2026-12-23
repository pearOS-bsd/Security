/* SPDX-License-Identifier: BSD-2-Clause. Host unit test of src/securityd/keybag.c (the user keybag behind kb_*): the sequence securityd's kcdatabase.cpp makes.
 * Built with -DKB_DIR=... -DTEST_HOME=... by tests/keybag-test.sh. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <pwd.h>
#include <time.h>
#include <uuid/uuid.h>
#include "keybag_helpers.h"
/* what the Mac's libSystem gives keybag.c: the host UUID, its text form, and the user's record (the home is the test's folder) */
int gethostuuid(uuid_t u, const struct timespec *t) { (void)t; memset(u, 0, sizeof(uuid_t)); return 0; }
void uuid_unparse_upper(const uuid_t u, char *out) { for (int i = 0; i < 16; i++) out += sprintf(out, "%s%02X", i == 4 || i == 6 || i == 8 || i == 10 ? "-" : "", u[i]); }
struct passwd *test_getpwuid(uid_t uid)
{
	static struct passwd pw; static char home[256];
	snprintf(home, sizeof home, "%s%s", TEST_HOME, uid == getuid() ? "" : "-other");
	pw.pw_uid = uid; pw.pw_gid = getgid(); pw.pw_dir = home;
	return &pw;
}
static int fails;
#define CHECK(what, got, want) do { int g_ = (got); if (g_ != (want)) { printf("FAIL %s: %d, want %d\n", what, g_, (int)(want)); fails++; } else printf("ok   %s: %d\n", what, g_); } while (0)
int main(void)
{
	service_context_t c; memset(&c, 0, sizeof c); c.s_uid = getuid(); c.s_id = 100001;
	bool locked = false, nopin = false;
	CHECK("load (no bag)", kb_load(&c), KB_BagNotFound);
	CHECK("unlock (not loaded)", kb_unlock(&c, "pw", 2), KB_BagNotLoaded);
	CHECK("create", kb_create(&c, "pw", 2), KB_Success);
	CHECK("create again", kb_create(&c, "pw", 2), KB_BagExists);
	CHECK("is_locked", kb_is_locked(&c, &locked, &nopin), KB_Success); CHECK("  unlocked after create", locked, 0); CHECK("  has pin", nopin, 0);
	CHECK("lock", kb_lock(&c), KB_Success);
	CHECK("is_locked", kb_is_locked(&c, &locked, NULL), KB_Success); CHECK("  locked", locked, 1);
	CHECK("unlock wrong", kb_unlock(&c, "px", 2), KB_GeneralError);
	CHECK("unlock", kb_unlock(&c, "pw", 2), KB_Success);
	CHECK("change_secret wrong old", kb_change_secret(&c, "xx", 2, "new", 3), KB_GeneralError);
	CHECK("change_secret", kb_change_secret(&c, "pw", 2, "newsecret", 9), KB_Success);
	CHECK("unload", kb_unload(&c), KB_Success);
	CHECK("load from file", kb_load(&c), KB_Success);
	CHECK("is_locked (loaded: locked)", kb_is_locked(&c, &locked, NULL), KB_Success); CHECK("  locked", locked, 1);
	CHECK("unlock old secret", kb_unlock(&c, "pw", 2), KB_GeneralError);
	CHECK("unlock new secret", kb_unlock(&c, "newsecret", 9), KB_Success);
	CHECK("reset (unlocked)", kb_reset(&c, "", 0), KB_Success);
	CHECK("is_locked", kb_is_locked(&c, &locked, &nopin), KB_Success); CHECK("  no pin after reset to empty", nopin, 1);
	CHECK("lock", kb_lock(&c), KB_Success);
	CHECK("unlock empty secret", kb_unlock(&c, "", 0), KB_Success);
	CHECK("set a secret", kb_change_secret(&c, "", 0, "pin", 3), KB_Success);
	CHECK("lock", kb_lock(&c), KB_Success);
	CHECK("reset (locked, with a secret)", kb_reset(&c, "z", 1), KB_GeneralError);
	CHECK("unlock", kb_unlock(&c, "pin", 3), KB_Success);
	CHECK("save", kb_save(&c), KB_Success);
	CHECK("wrap", kb_wrap_key(&c, 0, 0, 0, 0, 0, 0), KB_Unsupported);
	void *k = 0; size_t kl = 0;
	CHECK("stash get (none)", kb_stash_get_key(&c, &k, &kl), KB_GeneralError);
	CHECK("stash set", kb_stash_set_key(&c, "0123456789abcdef", 16), KB_Success);
	CHECK("stash get", kb_stash_get_key(&c, &k, &kl), KB_Success); CHECK("  length", (int)kl, 16); CHECK("  value", memcmp(k, "0123456789abcdef", 16), 0);
	CHECK("stash get is one-time", kb_stash_get_key(&c, &k, &kl), KB_GeneralError);
	service_context_t d = c; d.s_uid = c.s_uid + 1;
	CHECK("other user: no bag", kb_load(&d), KB_BagNotFound);
	printf(fails ? "FAILED %d\n" : "all passed\n", fails);
	return fails != 0;
}

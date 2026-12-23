/* SPDX-License-Identifier: BSD-2-Clause
 * kbtool create|load|unlock|lock|save|status|change|unload UID [PASSWORD [NEW]]: the user key bag calls of securityd (src/securityd/keybag.c: kb_create, kb_load, kb_unlock ...) in a program of
 * their own, to test them against the AppleKeyStore kernel service without the whole daemon.  Run as root. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include "keybag_helpers.h"
int main(int argc, char **argv) {
	if (argc < 3) return 2;
	service_context_t c; memset(&c, 0, sizeof c); c.s_uid = (uid_t)atoi(argv[2]);
	const char *pw = argc > 3 ? argv[3] : "", *np = argc > 4 ? argv[4] : "";
	const char *cmd = argv[1]; int rc;
	if (!strcmp(cmd, "create")) rc = kb_create(&c, pw, (int)strlen(pw));
	else if (!strcmp(cmd, "load")) rc = kb_load(&c);
	else if (!strcmp(cmd, "unlock")) { rc = kb_load(&c); if (rc == 0 || rc == KB_BagNotFound) rc = rc ? rc : kb_unlock(&c, pw, (int)strlen(pw)); }
	else if (!strcmp(cmd, "lock")) { rc = kb_load(&c); if (rc == 0) rc = kb_lock(&c); }
	else if (!strcmp(cmd, "save")) rc = kb_save(&c);
	else if (!strcmp(cmd, "change")) { rc = kb_load(&c); if (rc == 0) rc = kb_change_secret(&c, pw, (int)strlen(pw), np, (int)strlen(np)); }
	else if (!strcmp(cmd, "unload")) { rc = kb_load(&c); if (rc == 0) rc = kb_unload(&c); }
	else if (!strcmp(cmd, "status")) { bool l = false, n = false; rc = kb_load(&c); if (rc == 0) rc = kb_is_locked(&c, &l, &n); printf("locked=%d no_pin=%d\n", l, n); }
	else return 2;
	printf("%s: %d\n", cmd, rc); return rc != 0;
}

/* SPDX-License-Identifier: BSD-2-Clause
 * pamtest: what checkpw() does (libsecurity_checkpw), step by step, with the PAM results: the stack "checkpw".   pamtest USER PASSWORD */
#include <stdio.h>
typedef struct pam_handle pam_handle_t;
struct pam_conv { int (*conv)(int, const void **, void **, void *); void *data; };
extern int openpam_nullconv(int, const void **, void **, void *);
extern int pam_start(const char *, const char *, const struct pam_conv *, pam_handle_t **);
extern int pam_set_item(pam_handle_t *, int, const void *);
extern int pam_authenticate(pam_handle_t *, int);
extern int pam_acct_mgmt(pam_handle_t *, int);
extern int pam_end(pam_handle_t *, int);
extern void *dlopen(const char *, int);
extern char *dlerror(void);
int main(int argc, char **argv) {
	struct pam_conv c = { openpam_nullconv, 0 };
	pam_handle_t *h = 0;
	int r;
	if (argc < 3) return 2;
	if (!dlopen("/usr/lib/pam/pam_opendirectory.so.2", 2)) printf("dlopen: %s\n", dlerror());	/* libpam only says "system error" */
	r = pam_start("checkpw", argv[1], &c, &h); printf("pam_start %d\n", r); fflush(stdout);
	if (r) return 1;
	r = pam_set_item(h, 6 /* PAM_AUTHTOK */, argv[2]); printf("pam_set_item %d\n", r);
	r = pam_authenticate(h, 0); printf("pam_authenticate %d\n", r); fflush(stdout);
	if (!r) { r = pam_acct_mgmt(h, 0); printf("pam_acct_mgmt %d\n", r); }
	pam_end(h, r);
	return 0;
}

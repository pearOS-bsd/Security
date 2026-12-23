// SPDX-License-Identifier: BSD-2-Clause
// The keybag calls of securityd (securityd/src/keybag_helpers.h).  Apple's keybag_helpers.c forwards them to applekeystored / securityd_service and the
// AppleFDEKeyStore kext, none of which exist on pearOS (no AppleKeyStore keybag yet; the secd agent's key store is a separate piece).  Every call
// answers "failed" (-1) and sets nothing.  They are made for the login keychain with data protection (_SecProtectLoginKeychainWithDP, off here) and for
// keychain stashing; a keychain file that has its own password does not use them.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <mach/mach.h>
#include "keybag_helpers.h"

int kb_create(service_context_t *c, const void *s, int sl) { (void)c; (void)s; (void)sl; return -1; }
int kb_load(service_context_t *c) { (void)c; return -1; }
int kb_load_uid(uid_t uid) { (void)uid; return -1; }
int kb_unload(service_context_t *c) { (void)c; return -1; }
int kb_save(service_context_t *c) { (void)c; return -1; }
int kb_unlock(service_context_t *c, const void *s, int sl) { (void)c; (void)s; (void)sl; return -1; }
int kb_lock(service_context_t *c) { (void)c; return -1; }
int kb_change_secret(service_context_t *c, const void *s, int sl, const void *n, int nl) { (void)c; (void)s; (void)sl; (void)n; (void)nl; return -1; }
int kb_is_locked(service_context_t *c, bool *locked, bool *no_pin) { (void)c; (void)locked; (void)no_pin; return -1; }
int kb_reset(service_context_t *c, const void *s, int sl) { (void)c; (void)s; (void)sl; return -1; }
int kb_wrap_key(service_context_t *c, const void *k, int ks, keyclass_t kc, void **w, int *ws, keyclass_t *wc) { (void)c; (void)k; (void)ks; (void)kc; (void)w; (void)ws; (void)wc; return -1; }
int kb_unwrap_key(service_context_t *c, const void *w, int ws, keyclass_t wc, void **k, int *ks) { (void)c; (void)w; (void)ws; (void)wc; (void)k; (void)ks; return -1; }
int kb_stash_set_key(service_context_t *c, const void *k, int kl) { (void)c; (void)k; (void)kl; return -1; }
int kb_stash_load_key(service_context_t *c, const void *k, int kl) { (void)c; (void)k; (void)kl; return -1; }
int kb_stash_get_key(service_context_t *c, void **k, size_t *kl) { (void)c; (void)k; (void)kl; return -1; }

// SPDX-License-Identifier: BSD-2-Clause
// The user keybag behind the keybag calls of securityd (securityd/src/keybag_helpers.h), on the AppleKeyStore kernel service of darwinator.
//
// On macOS Apple's keybag_helpers.c forwards every kb_* call to applekeystored, which keeps the user keybag in the AppleKeyStore kernel service.  Here the calls are made to that
// service directly with libaks (AppleKeyStore.framework of the Mac, from the shared cache): aks_create_bag, aks_save_bag, aks_load_bag, aks_unlock_bag, aks_lock_bag,
// aks_change_secret, aks_get_lock_state.  The bag is Apple's key bag format; the file is ~/Library/Keychains/<host uuid>/user.kb of the user, as on the Mac.  The kernel keeps the
// unlocked state, so the user's secd sees a bag that securityd unlocked (handle 0 of a process of that user is its bag).  The kernel binds a bag to the effective user id of the
// caller, so securityd (root) takes the user's id for the calls (seteuid under the lock of this file).
//   * kb_wrap_key / kb_unwrap_key answer KB_Unsupported, exactly as Apple's keybag_helpers.c (applekeystored has no wrap/unwrap).
//   * The stash of the keychain master key is a root-only file (the stash calls of the Mac go to the AppleFDEKeyStore, not given by darwinator yet).
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <pthread.h>
#include <pwd.h>
#include <sys/types.h>
#include <sys/stat.h>
#if __has_include(<uuid/uuid.h>)
#include <uuid/uuid.h>
#else
typedef unsigned char uuid_t[16]; typedef char uuid_string_t[37]; void uuid_unparse_upper(const uuid_t, char *);
#endif
#include "keybag_helpers.h"
#include "libaks.h"

extern int gethostuuid(uuid_t, const struct timespec *);
#ifndef KB_DIR
#define KB_DIR "/private/var/db/keybags"	// the stash (root): where applekeystored keeps persona.kb on the Mac
#endif
static pthread_mutex_t kb_mu = PTHREAD_MUTEX_INITIALIZER;
#define KB_MAX 64
static struct { bool used; uid_t uid; keybag_handle_t h; } maps[KB_MAX];

static void wipe(void *p, size_t n) { volatile uint8_t *v = p; while (n--) *v++ = 0; }
static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static uint32_t get32(const uint8_t *p) { return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void path_of(uid_t uid, const char *kind, char *out, size_t n) { snprintf(out, n, KB_DIR "/%s-%u.kb", kind, (unsigned)uid); }
static int write_file(const char *path, const uint8_t *buf, size_t n)
{
	char tmp[1100]; snprintf(tmp, sizeof tmp, "%s.tmp", path);
	(void)mkdir(KB_DIR, 0755);
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0) return -1;
	ssize_t w = write(fd, buf, n);
	int ok = (w == (ssize_t)n) && fsync(fd) == 0;
	close(fd);
	if (!ok || rename(tmp, path) != 0) { unlink(tmp); return -1; }
	return 0;
}

// ~/Library/Keychains/<host uuid>/user.kb of the user
static bool user_kb_path(uid_t uid, char *out, size_t n)
{
	struct passwd *pw = getpwuid(uid); uuid_t hu; struct timespec to = { 30, 0 }; char us[37];
	if (!pw || !pw->pw_dir || pw->pw_dir[0] != '/' || gethostuuid(hu, &to) != 0) return false;
	uuid_unparse_upper(hu, us);
	snprintf(out, n, "%s/Library/Keychains/%s/user.kb", pw->pw_dir, us);
	return true;
}
static int user_kb_write(uid_t uid, const void *d, int len)
{
	char p[1100], dir[1100], tmp[1200]; struct passwd *pw = getpwuid(uid);
	if (!user_kb_path(uid, p, sizeof p) || !pw) return -1;
	snprintf(dir, sizeof dir, "%s/Library", pw->pw_dir); mkdir(dir, 0700); chown(dir, uid, pw->pw_gid);
	snprintf(dir, sizeof dir, "%s/Library/Keychains", pw->pw_dir); mkdir(dir, 0700); chown(dir, uid, pw->pw_gid);
	strlcpy(dir, p, sizeof dir); *strrchr(dir, '/') = 0; mkdir(dir, 0700); chown(dir, uid, pw->pw_gid);
	snprintf(tmp, sizeof tmp, "%s.tmp", p);
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0) return -1;
	int ok = write(fd, d, (size_t)len) == len && fsync(fd) == 0 && fchown(fd, uid, pw->pw_gid) == 0;
	close(fd);
	if (!ok || rename(tmp, p) != 0) { unlink(tmp); return -1; }
	return 0;
}
// 0: read, 1: no file, -1: error
static int user_kb_read(uid_t uid, uint8_t *buf, int cap, int *len)
{
	char p[1100];
	if (!user_kb_path(uid, p, sizeof p)) return -1;
	int fd = open(p, O_RDONLY);
	if (fd < 0) return errno == ENOENT ? 1 : -1;
	ssize_t r = read(fd, buf, (size_t)cap);
	close(fd);
	if (r <= 0) return -1;
	*len = (int)r;
	return 0;
}

static int kb_map(uid_t uid) { for (int i = 0; i < KB_MAX; i++) if (maps[i].used && maps[i].uid == uid) return i; return -1; }
static int kb_map_new(uid_t uid, keybag_handle_t h) { for (int i = 0; i < KB_MAX; i++) if (!maps[i].used) { maps[i].used = true; maps[i].uid = uid; maps[i].h = h; return i; } return -1; }

// the kernel binds a bag to the effective user id of the caller: act as the user for the call (the lock above makes it one thread at a time)
#define AS_USER(uid, code) do { uid_t saved_ = geteuid(); if ((uid) != saved_) (void)seteuid(uid); code; if ((uid) != saved_) (void)seteuid(saved_); } while (0)

static int kb_rc(int aks)
{
	switch (aks) {
	case 0: return KB_Success;
	case kAKSReturnNotFound: return KB_BagNotFound;
	case kAKSReturnBadArgument: return KB_BagNotLoaded;
	case kAKSReturnDecodeError: return KB_BagError;
	case kAKSReturnBadPassword: return KB_GeneralError;	// as applekeystored: keybag_helpers.c maps the bad password to the default error
	default: return KB_GeneralError;
	}
}
static int kb_save_locked(uid_t uid, keybag_handle_t h)
{
	void *d = NULL; int l = 0, r;
	AS_USER(uid, r = aks_save_bag(h, &d, &l));
	if (r != 0) return KB_BagError;
	r = user_kb_write(uid, d, l);
	aks_dealloc(d, (size_t)l);
	return r == 0 ? KB_Success : KB_BagError;
}

int kb_create(service_context_t *c, const void *s, int sl)
{
	int rc = KB_GeneralError; keybag_handle_t h = -1; char p[1100]; struct stat st;
	pthread_mutex_lock(&kb_mu);
	if (kb_map(c->s_uid) >= 0 || (user_kb_path(c->s_uid, p, sizeof p) && stat(p, &st) == 0)) { rc = KB_BagExists; goto out; }
	{ int r; AS_USER(c->s_uid, r = aks_create_bag(s, sl, kAppleKeyStoreDeviceBag, &h)); if (r != 0) { rc = kb_rc(r); goto out; } }
	if (kb_map_new(c->s_uid, h) < 0) { AS_USER(c->s_uid, aks_unload_bag(h)); goto out; }
	rc = kb_save_locked(c->s_uid, h);
	if (rc != KB_Success) { int m = kb_map(c->s_uid); AS_USER(c->s_uid, aks_unload_bag(h)); if (m >= 0) maps[m].used = false; }
out:
	pthread_mutex_unlock(&kb_mu);
	return rc;
}

int kb_load(service_context_t *c)
{
	int rc, len = 0; keybag_handle_t h = -1; uint8_t *buf = NULL;
	pthread_mutex_lock(&kb_mu);
	if (kb_map(c->s_uid) >= 0) { rc = KB_Success; goto out; }	// already in the kernel
	buf = malloc(65536);
	if (!buf) { rc = KB_GeneralError; goto out; }
	int r = user_kb_read(c->s_uid, buf, 65536, &len);
	if (r != 0) { rc = r > 0 ? KB_BagNotFound : KB_BagError; goto out; }
	{ AS_USER(c->s_uid, r = aks_load_bag(buf, len, &h)); }
	if (r != 0) { rc = KB_BagError; goto out; }
	if (kb_map_new(c->s_uid, h) < 0) { AS_USER(c->s_uid, aks_unload_bag(h)); rc = KB_GeneralError; goto out; }
	rc = KB_Success;
out:
	free(buf);
	pthread_mutex_unlock(&kb_mu);
	return rc;
}
int kb_load_uid(uid_t uid) { service_context_t c; memset(&c, 0, sizeof c); c.s_uid = uid; return kb_load(&c); }

int kb_unload(service_context_t *c)
{
	int rc = KB_BagNotLoaded;
	pthread_mutex_lock(&kb_mu);
	int m = kb_map(c->s_uid);
	if (m >= 0) { keybag_handle_t h = maps[m].h; AS_USER(c->s_uid, aks_unload_bag(h)); maps[m].used = false; rc = KB_Success; }
	pthread_mutex_unlock(&kb_mu);
	return rc;
}

int kb_save(service_context_t *c)
{
	int rc = KB_BagNotLoaded;
	pthread_mutex_lock(&kb_mu);
	int m = kb_map(c->s_uid);
	if (m >= 0) rc = kb_save_locked(c->s_uid, maps[m].h);
	pthread_mutex_unlock(&kb_mu);
	return rc;
}

int kb_unlock(service_context_t *c, const void *s, int sl)
{
	int rc = KB_BagNotLoaded;
	pthread_mutex_lock(&kb_mu);
	int m = kb_map(c->s_uid);
	if (m >= 0) { int r; keybag_handle_t h = maps[m].h; AS_USER(c->s_uid, r = aks_unlock_bag(h, s, sl)); rc = kb_rc(r); }
	pthread_mutex_unlock(&kb_mu);
	return rc;
}

int kb_lock(service_context_t *c)
{
	int rc = KB_BagNotLoaded;
	pthread_mutex_lock(&kb_mu);
	int m = kb_map(c->s_uid);
	if (m >= 0) { int r; keybag_handle_t h = maps[m].h; AS_USER(c->s_uid, r = aks_lock_bag(h)); rc = kb_rc(r); }
	pthread_mutex_unlock(&kb_mu);
	return rc;
}

int kb_change_secret(service_context_t *c, const void *s, int sl, const void *n, int nl)
{
	int rc = KB_BagNotLoaded;
	pthread_mutex_lock(&kb_mu);
	int m = kb_map(c->s_uid);
	if (m < 0) goto out;
	{ int r; keybag_handle_t h = maps[m].h; AS_USER(c->s_uid, r = aks_change_secret(h, s, sl, n, nl, NULL, 0, NULL)); rc = kb_rc(r); }
	if (rc == KB_Success) rc = kb_save_locked(c->s_uid, maps[m].h);
out:
	pthread_mutex_unlock(&kb_mu);
	return rc;
}

int kb_is_locked(service_context_t *c, bool *locked, bool *no_pin)
{
	int rc = KB_BagNotLoaded;
	pthread_mutex_lock(&kb_mu);
	int m = kb_map(c->s_uid);
	if (m >= 0) {
		keybag_state_t st = 0; int r; keybag_handle_t h = maps[m].h;
		AS_USER(c->s_uid, r = aks_get_lock_state(h, &st));
		rc = kb_rc(r);
		if (rc == KB_Success) { if (locked) *locked = (st & keybag_state_locked) != 0; if (no_pin) *no_pin = (st & keybag_state_no_pin) != 0; }
	}
	pthread_mutex_unlock(&kb_mu);
	return rc;
}

// Reset the passcode of a bag without the old one (an administrator reset the user's password): possible while the bag is unlocked, the kernel then re-seals the class keys it holds;
// a locked bag cannot be reset (the keys are not there).
int kb_reset(service_context_t *c, const void *s, int sl)
{
	int rc = KB_BagNotLoaded;
	pthread_mutex_lock(&kb_mu);
	int m = kb_map(c->s_uid);
	if (m < 0) goto out;
	{ int r; keybag_handle_t h = maps[m].h; AS_USER(c->s_uid, r = aks_change_secret(h, NULL, 0, s, sl, NULL, 0, NULL)); rc = kb_rc(r); }
	if (rc == KB_Success) rc = kb_save_locked(c->s_uid, maps[m].h);
out:
	pthread_mutex_unlock(&kb_mu);
	return rc;
}

// Apple: "applekeystored wont support wrap/unwrap operation" (keybag_helpers.c): KB_Unsupported.
int kb_wrap_key(service_context_t *c, const void *k, int ks, keyclass_t kc, void **w, int *ws, keyclass_t *wc)
{ (void)c; (void)k; (void)ks; (void)kc; (void)w; (void)ws; (void)wc; return KB_Unsupported; }
int kb_unwrap_key(service_context_t *c, const void *w, int ws, keyclass_t wc, void **k, int *ks)
{ (void)c; (void)w; (void)ws; (void)wc; (void)k; (void)ks; return KB_Unsupported; }

// The stash of the keychain master key.  Apple: the key goes to the AppleFDEKeyStore (kernel memory, flagged for the reboot NVRAM blob) and to applekeystored; the
// get call is one-time (the key is removed when it is returned).  Here: a root-only file, written whole and removed by the get call.
#define KB_MAX_KEY 64
int kb_stash_set_key(service_context_t *c, const void *k, int kl)
{
	char p[256]; uint8_t f[4 + KB_MAX_KEY];
	if (!k || kl <= 0 || kl > KB_MAX_KEY) return KB_GeneralError;
	put32(f, (uint32_t)kl); memcpy(f + 4, k, (size_t)kl);
	path_of(c->s_uid, "stash", p, sizeof p);
	int rc = write_file(p, f, 4 + (size_t)kl) == 0 ? KB_Success : KB_GeneralError;
	wipe(f, sizeof f);
	return rc;
}
// applekeystored_client_stash_load: take the key given by the caller as the stash of the session (used after securityd restarts).  Same file.
int kb_stash_load_key(service_context_t *c, const void *k, int kl) { return kb_stash_set_key(c, k, kl); }
int kb_stash_get_key(service_context_t *c, void **k, size_t *kl)
{
	char p[256]; uint8_t f[4 + KB_MAX_KEY + 1];
	path_of(c->s_uid, "stash", p, sizeof p);
	int fd = open(p, O_RDONLY);
	if (fd < 0) return KB_GeneralError;
	ssize_t r = read(fd, f, sizeof f);
	close(fd);
	unlink(p);			// one-time
	if (r < 5 || get32(f) != (uint32_t)(r - 4)) { wipe(f, sizeof f); return KB_GeneralError; }
	*kl = (size_t)(r - 4);
	*k = calloc(1, *kl);
	if (!*k) { wipe(f, sizeof f); return KB_GeneralError; }
	memcpy(*k, f + 4, *kl);
	wipe(f, sizeof f);
	return KB_Success;
}

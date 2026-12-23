// SPDX-License-Identifier: BSD-2-Clause
// The user keybag behind the keybag calls of securityd (securityd/src/keybag_helpers.h).
//
// On macOS Apple's keybag_helpers.c forwards every kb_* call to applekeystored (os_feature_enabled(AppleKeyStore, applekeystored) is "FeatureComplete" on 26.7.2),
// which keeps the user keybag in the AppleFDEKeyStore / AppleKeyStore kernel service, and the stash calls go to the AppleFDEKeyStore user client.  pearOS has neither
// the kext nor Apple's daemon, so securityd keeps the keybag itself: same calls, same answers (the KB_* codes of keybag_helpers.h), real cryptography.
//
// Differences that cannot be avoided (see docs/development/SECURITYD-LEGACY.md, "Keybag"):
//   * The file is ours, not Apple's keybag format: Apple's bag is wrapped by the UID key of the hardware.  File: /private/var/db/keybags/user-UID.kb (root 0600; the
//     folder is where applekeystored keeps persona.kb on the Mac).
//   * The unlocked state lives in this process, not in a kernel service: a program that is not securityd (secd) cannot see it.  That needs a key store service
//     shared by the daemons (the secd key store, src/secd/aks.c, is the other half); until it exists the keybag here is unlocked by the login keychain password
//     and answers is_locked / lock / change_secret like Apple's, and nothing else reads it.
//   * kb_wrap_key / kb_unwrap_key answer KB_Unsupported, exactly as Apple's keybag_helpers.c (applekeystored has no wrap/unwrap).
//
// Bag (file): "PKB1", u32 iterations, u32 flags (1 = no passcode), 16 byte salt, then the master key K (32 bytes) wrapped with AES-256-GCM under
// KEK = PBKDF2-HMAC-SHA256(secret, salt, iterations): 12 byte iv, 32 byte ciphertext, 16 byte tag.  Four class keys (the data protection classes A to D)
// follow, each wrapped with GCM under K.  A wrong secret fails the tag of K.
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
#include <sys/types.h>
#include <sys/stat.h>
#include "keybag_helpers.h"

#ifdef KB_OPENSSL		// host unit test (tests/keybag-test.sh), the target build uses the CommonCrypto of the system
#include <openssl/evp.h>
#include <openssl/rand.h>
static int kb_rand(void *p, size_t n) { return RAND_bytes(p, (int)n) == 1 ? 0 : -1; }
static int kb_kdf(const void *pw, size_t pl, const uint8_t *salt, size_t sl, uint32_t it, uint8_t out[32])
{ return PKCS5_PBKDF2_HMAC(pw, (int)pl, salt, (int)sl, (int)it, EVP_sha256(), 32, out) == 1 ? 0 : -1; }
static int kb_gcm(int enc, const uint8_t key[32], const uint8_t iv[12], const uint8_t *in, size_t n, uint8_t *out, uint8_t tag[16])
{
	EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l = 0, ok; if (!c) return -1;
	ok = EVP_CipherInit_ex(c, EVP_aes_256_gcm(), NULL, key, iv, enc) == 1;
	if (ok && !enc) ok = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1;
	if (ok && n) ok = EVP_CipherUpdate(c, out, &l, in, (int)n) == 1;
	if (ok) ok = EVP_CipherFinal_ex(c, out + l, &l) == 1;
	if (ok && enc) ok = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
	EVP_CIPHER_CTX_free(c); return ok ? 0 : -1;
}
#else
typedef int CCCryptorStatus;
CCCryptorStatus CCRandomGenerateBytes(void *bytes, size_t count);
int CCKeyDerivationPBKDF(uint32_t alg, const char *pw, size_t pwl, const uint8_t *salt, size_t sl, uint32_t prf, uint32_t rounds, uint8_t *out, size_t outl);
CCCryptorStatus CCCryptorGCMOneshotEncrypt(uint32_t alg, const void *key, size_t keyl, const void *iv, size_t ivl, const void *aad, size_t aadl, const void *in, size_t inl, void *out, void *tag, size_t tagl);
CCCryptorStatus CCCryptorGCMOneshotDecrypt(uint32_t alg, const void *key, size_t keyl, const void *iv, size_t ivl, const void *aad, size_t aadl, const void *in, size_t inl, void *out, const void *tag, size_t tagl);
static int kb_rand(void *p, size_t n) { return CCRandomGenerateBytes(p, n) == 0 ? 0 : -1; }
static int kb_kdf(const void *pw, size_t pl, const uint8_t *salt, size_t sl, uint32_t it, uint8_t out[32])
{ return CCKeyDerivationPBKDF(2 /* kCCPBKDF2 */, pw, pl, salt, sl, 5 /* kCCPRFHmacAlgSHA256 */, it, out, 32) == 0 ? 0 : -1; }
static int kb_gcm(int enc, const uint8_t key[32], const uint8_t iv[12], const uint8_t *in, size_t n, uint8_t *out, uint8_t tag[16])
{
	return (enc ? CCCryptorGCMOneshotEncrypt(0 /* kCCAlgorithmAES */, key, 32, iv, 12, NULL, 0, in, n, out, tag, 16)
	            : CCCryptorGCMOneshotDecrypt(0, key, 32, iv, 12, NULL, 0, in, n, out, tag, 16)) == 0 ? 0 : -1;
}
#endif

#ifndef KB_DIR
#define KB_DIR "/private/var/db/keybags"
#endif
#define KB_ITER 20000u
#define KB_NCLASS 4
#define KB_MAGIC "PKB1"
#define KB_FLAG_NOPIN 1u
// magic 4, iterations 4, flags 4, salt 16, wrapped K (iv 12 + ct 32 + tag 16 = 60), 4 class keys (60 each)
#define KB_WRAPPED 60
#define KB_FILE (4 + 4 + 4 + 16 + KB_WRAPPED + KB_NCLASS * KB_WRAPPED)

struct bag {
	uid_t uid;
	bool used, unlocked, nopin;
	uint32_t iter;
	uint8_t salt[16];
	uint8_t wk[KB_WRAPPED];			// K wrapped under the KEK of the secret
	uint8_t wc[KB_NCLASS][KB_WRAPPED];	// class keys wrapped under K
	uint8_t K[32];				// only when unlocked
};
#define KB_MAX 64
static struct bag bags[KB_MAX];
static pthread_mutex_t kb_mu = PTHREAD_MUTEX_INITIALIZER;

static void wipe(void *p, size_t n) { volatile uint8_t *v = p; while (n--) *v++ = 0; }
static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static uint32_t get32(const uint8_t *p) { return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static int wrap(const uint8_t key[32], const uint8_t in[32], uint8_t out[KB_WRAPPED])
{
	if (kb_rand(out, 12) != 0) return -1;
	return kb_gcm(1, key, out, in, 32, out + 12, out + 44);
}
static int unwrap(const uint8_t key[32], const uint8_t in[KB_WRAPPED], uint8_t out[32])
{
	uint8_t tag[16]; memcpy(tag, in + 44, 16);
	return kb_gcm(0, key, in, in + 12, 32, out, tag);
}
static int kek(const void *secret, int len, const struct bag *b, uint8_t out[32])
{
	return kb_kdf(len > 0 ? secret : "", (size_t)(len > 0 ? len : 0), b->salt, sizeof b->salt, b->iter, out);
}

static struct bag *find(uid_t uid, bool make)
{
	struct bag *free_ = NULL;
	for (int i = 0; i < KB_MAX; i++) {
		if (bags[i].used && bags[i].uid == uid) return &bags[i];
		if (!bags[i].used && !free_) free_ = &bags[i];
	}
	if (make && free_) { memset(free_, 0, sizeof *free_); free_->used = true; free_->uid = uid; return free_; }
	return NULL;
}
static void drop(struct bag *b) { wipe(b, sizeof *b); }

static void path_of(uid_t uid, const char *kind, char *out, size_t n) { snprintf(out, n, KB_DIR "/%s-%u.kb", kind, (unsigned)uid); }

static int write_file(const char *path, const uint8_t *buf, size_t n)
{
	char tmp[256]; snprintf(tmp, sizeof tmp, "%s.tmp", path);
	(void)mkdir(KB_DIR, 0755);
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0) return -1;
	ssize_t w = write(fd, buf, n);
	int ok = (w == (ssize_t)n) && fsync(fd) == 0;
	close(fd);
	if (!ok || rename(tmp, path) != 0) { unlink(tmp); return -1; }
	return 0;
}
static int read_file(const char *path, uint8_t *buf, size_t n)
{
	int fd = open(path, O_RDONLY);
	if (fd < 0) return errno == ENOENT ? 1 : -1;
	ssize_t r = read(fd, buf, n + 1);
	close(fd);
	return r == (ssize_t)n ? 0 : -1;
}

static int bag_save(struct bag *b)
{
	uint8_t f[KB_FILE]; char p[256];
	memcpy(f, KB_MAGIC, 4); put32(f + 4, b->iter); put32(f + 8, b->nopin ? KB_FLAG_NOPIN : 0);
	memcpy(f + 12, b->salt, 16); memcpy(f + 28, b->wk, KB_WRAPPED);
	for (int i = 0; i < KB_NCLASS; i++) memcpy(f + 28 + KB_WRAPPED * (1 + i), b->wc[i], KB_WRAPPED);
	path_of(b->uid, "user", p, sizeof p);
	return write_file(p, f, sizeof f) == 0 ? KB_Success : KB_BagError;
}
// 0: loaded, 1: no file, -1: bad file
static int bag_read(struct bag *b)
{
	uint8_t f[KB_FILE]; char p[256];
	path_of(b->uid, "user", p, sizeof p);
	int rc = read_file(p, f, sizeof f);
	if (rc != 0) return rc;
	if (memcmp(f, KB_MAGIC, 4) != 0) return -1;
	b->iter = get32(f + 4); b->nopin = (get32(f + 8) & KB_FLAG_NOPIN) != 0;
	if (b->iter < 1000 || b->iter > 10000000u) return -1;
	memcpy(b->salt, f + 12, 16); memcpy(b->wk, f + 28, KB_WRAPPED);
	for (int i = 0; i < KB_NCLASS; i++) memcpy(b->wc[i], f + 28 + KB_WRAPPED * (1 + i), KB_WRAPPED);
	b->unlocked = false;
	return 0;
}
static int bag_unlock(struct bag *b, const void *secret, int len)
{
	uint8_t kk[32], K[32];
	if (kek(secret, len, b, kk) != 0) return KB_GeneralError;
	int rc = unwrap(kk, b->wk, K);
	wipe(kk, sizeof kk);
	if (rc != 0) return KB_GeneralError;		// bad secret: applekeystored answers kAKSReturnBadPassword, which keybag_helpers.c maps to the default
	memcpy(b->K, K, 32); wipe(K, sizeof K);
	b->unlocked = true;
	return KB_Success;
}
static int bag_rewrap(struct bag *b, const void *secret, int len)	// K is known (unlocked): new salt, new KEK
{
	uint8_t kk[32];
	if (kb_rand(b->salt, sizeof b->salt) != 0) return KB_GeneralError;
	b->iter = KB_ITER; b->nopin = len <= 0;
	if (kek(secret, len, b, kk) != 0) return KB_GeneralError;
	int rc = wrap(kk, b->K, b->wk);
	wipe(kk, sizeof kk);
	return rc == 0 ? KB_Success : KB_GeneralError;
}

int kb_create(service_context_t *c, const void *s, int sl)
{
	int rc = KB_GeneralError;
	pthread_mutex_lock(&kb_mu);
	struct bag *b = find(c->s_uid, false);
	char p[256]; struct stat st;
	path_of(c->s_uid, "user", p, sizeof p);
	if (b || stat(p, &st) == 0) { rc = KB_BagExists; goto out; }
	if (!(b = find(c->s_uid, true))) goto out;
	if (kb_rand(b->K, 32) != 0) goto fail;
	for (int i = 0; i < KB_NCLASS; i++) {
		uint8_t ck[32];
		if (kb_rand(ck, 32) != 0 || wrap(b->K, ck, b->wc[i]) != 0) { wipe(ck, 32); goto fail; }
		wipe(ck, 32);
	}
	if (bag_rewrap(b, s, sl) != KB_Success) goto fail;
	b->unlocked = true;
	rc = bag_save(b);
	if (rc != KB_Success) goto fail;
	goto out;
fail:
	if (b) drop(b);
out:
	pthread_mutex_unlock(&kb_mu);
	return rc;
}

int kb_load(service_context_t *c)
{
	int rc;
	pthread_mutex_lock(&kb_mu);
	if (find(c->s_uid, false)) { rc = KB_Success; goto out; }	// already in memory
	struct bag *b = find(c->s_uid, true);
	if (!b) { rc = KB_GeneralError; goto out; }
	int r = bag_read(b);
	if (r == 0) rc = KB_Success;
	else { drop(b); rc = r > 0 ? KB_BagNotFound : KB_BagError; }
out:
	pthread_mutex_unlock(&kb_mu);
	return rc;
}
int kb_load_uid(uid_t uid) { service_context_t c; memset(&c, 0, sizeof c); c.s_uid = uid; return kb_load(&c); }

int kb_unload(service_context_t *c)
{
	pthread_mutex_lock(&kb_mu);
	struct bag *b = find(c->s_uid, false);
	if (b) drop(b);
	pthread_mutex_unlock(&kb_mu);
	return b ? KB_Success : KB_BagNotLoaded;
}

int kb_save(service_context_t *c)
{
	int rc = KB_BagNotLoaded;
	pthread_mutex_lock(&kb_mu);
	struct bag *b = find(c->s_uid, false);
	if (b) rc = bag_save(b);
	pthread_mutex_unlock(&kb_mu);
	return rc;
}

int kb_unlock(service_context_t *c, const void *s, int sl)
{
	int rc = KB_BagNotLoaded;
	pthread_mutex_lock(&kb_mu);
	struct bag *b = find(c->s_uid, false);
	if (b) rc = bag_unlock(b, s, sl);
	pthread_mutex_unlock(&kb_mu);
	return rc;
}

int kb_lock(service_context_t *c)
{
	int rc = KB_BagNotLoaded;
	pthread_mutex_lock(&kb_mu);
	struct bag *b = find(c->s_uid, false);
	if (b) { wipe(b->K, sizeof b->K); b->unlocked = false; rc = KB_Success; }
	pthread_mutex_unlock(&kb_mu);
	return rc;
}

int kb_change_secret(service_context_t *c, const void *s, int sl, const void *n, int nl)
{
	int rc = KB_BagNotLoaded;
	pthread_mutex_lock(&kb_mu);
	struct bag *b = find(c->s_uid, false);
	if (!b) goto out;
	// the old secret must open the bag (applekeystored checks it even when the bag is unlocked)
	{
		struct bag t = *b;
		rc = bag_unlock(&t, s, sl);
		if (rc == KB_Success) { memcpy(b->K, t.K, 32); b->unlocked = true; }
		wipe(&t, sizeof t);
	}
	if (rc != KB_Success) goto out;
	if ((rc = bag_rewrap(b, n, nl)) != KB_Success) goto out;
	rc = bag_save(b);
out:
	pthread_mutex_unlock(&kb_mu);
	return rc;
}

int kb_is_locked(service_context_t *c, bool *locked, bool *no_pin)
{
	int rc = KB_BagNotLoaded;
	pthread_mutex_lock(&kb_mu);
	struct bag *b = find(c->s_uid, false);
	if (b) { if (locked) *locked = !b->unlocked; if (no_pin) *no_pin = b->nopin; rc = KB_Success; }
	pthread_mutex_unlock(&kb_mu);
	return rc;
}

// Reset the passcode of a bag without the old one: Apple does it for a user whose password was reset by an administrator; the bag keeps its keys only when it is
// unlocked at that moment (K in memory).  A locked bag cannot be reset: the keys are gone, the bag is made new (what applekeystored does: kb_create follows).
int kb_reset(service_context_t *c, const void *s, int sl)
{
	int rc = KB_BagNotLoaded;
	pthread_mutex_lock(&kb_mu);
	struct bag *b = find(c->s_uid, false);
	if (!b) goto out;
	if (!b->unlocked) { rc = KB_GeneralError; goto out; }
	if ((rc = bag_rewrap(b, s, sl)) != KB_Success) goto out;
	rc = bag_save(b);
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

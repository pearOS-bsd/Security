/* SPDX-License-Identifier: BSD-2-Clause
 * The key store behind secd (libaks calls of compat/libaks.h) for pearOS: there is no AppleKeyStore.kext here, so the key bag is a file
 * and the keys live in this process.  Same behaviour as Apple's tests/secdmockaks (the reference): class keys, AES key wrap (RFC 3394, wrapped = key + 8),
 * lock/unlock with a passcode, reference keys whose blob can be turned back into the key.  Not Apple's on-disk bag format (that one is bound to the
 * hardware UID); keychain items made by a real Mac's AKS cannot be opened here and the other way round, as on any other machine.
 * Crypto: AKS_OPENSSL (host unit test on FreeBSD, tests/aks-test.sh) or the CommonCrypto of the Mac (the pearOS build; run-time symbols). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <pthread.h>
#include <pwd.h>
#include <sys/stat.h>
#include "libaks.h"

#ifdef AKS_OPENSSL
#include <openssl/evp.h>
#include <openssl/rand.h>
static void uuid_generate(uuid_t u) { RAND_bytes(u, 16); u[6] = (u[6] & 0x0f) | 0x40; u[8] = (u[8] & 0x3f) | 0x80; }
static void uuid_copy(uuid_t d, const uuid_t s) { memcpy(d, s, 16); }
static void uuid_unparse_lower(const uuid_t u, char *o) { snprintf(o, 37, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", u[0],u[1],u[2],u[3],u[4],u[5],u[6],u[7],u[8],u[9],u[10],u[11],u[12],u[13],u[14],u[15]); }
static int rnd(void *p, size_t n) { return RAND_bytes(p, (int)n) == 1 ? 0 : -1; }
static int kdf(const void *pw, size_t pwl, const uint8_t *salt, size_t sl, uint32_t it, uint8_t *out) {
	return PKCS5_PBKDF2_HMAC(pw, (int)pwl, salt, (int)sl, (int)it, EVP_sha256(), 32, out) == 1 ? 0 : -1; }
static int ecb(const uint8_t *key, int keylen, const uint8_t in[16], uint8_t out[16], int enc) {
	EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l = 0, ok = 0; if (!c) return -1;
	ok = EVP_CipherInit_ex(c, keylen == 32 ? EVP_aes_256_ecb() : EVP_aes_128_ecb(), NULL, key, NULL, enc) == 1 && (EVP_CIPHER_CTX_set_padding(c, 0), EVP_CipherUpdate(c, out, &l, in, 16) == 1);
	EVP_CIPHER_CTX_free(c); return ok ? 0 : -1; }
static int gcm(int enc, const uint8_t key[32], const uint8_t iv[12], const uint8_t *in, size_t n, uint8_t *out, uint8_t tag[16]) {
	EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l = 0, ok; if (!c) return -1;
	ok = EVP_CipherInit_ex(c, EVP_aes_256_gcm(), NULL, key, iv, enc) == 1;
	if (ok && !enc) ok = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1;
	if (ok && n) ok = EVP_CipherUpdate(c, out, &l, in, (int)n) == 1;
	if (ok) ok = EVP_CipherFinal_ex(c, out + l, &l) == 1;
	if (ok && enc) ok = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
	EVP_CIPHER_CTX_free(c); return ok ? 0 : -1; }
#else
#include <uuid/uuid.h>
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonRandom.h>
CCCryptorStatus CCCrypt(CCOperation op, CCAlgorithm alg, CCOptions opts, const void *key, size_t keyl, const void *iv, const void *in, size_t inl, void *out, size_t outl, size_t *moved);
int CCKeyDerivationPBKDF(uint32_t alg, const char *pw, size_t pwl, const uint8_t *salt, size_t sl, uint32_t prf, uint32_t rounds, uint8_t *out, size_t outl);
CCCryptorStatus CCCryptorGCMOneshotEncrypt(CCAlgorithm alg, const void *key, size_t keyl, const void *iv, size_t ivl, const void *aad, size_t aadl, const void *in, size_t inl, void *out, void *tag, size_t tagl);
CCCryptorStatus CCCryptorGCMOneshotDecrypt(CCAlgorithm alg, const void *key, size_t keyl, const void *iv, size_t ivl, const void *aad, size_t aadl, const void *in, size_t inl, void *out, const void *tag, size_t tagl);
static int rnd(void *p, size_t n) { return CCRandomGenerateBytes(p, n) == 0 ? 0 : -1; }
static int kdf(const void *pw, size_t pwl, const uint8_t *salt, size_t sl, uint32_t it, uint8_t *out) {
	return CCKeyDerivationPBKDF(2 /*kCCPBKDF2*/, pw, pwl, salt, sl, 5 /*kCCPRFHmacAlgSHA256*/, it, out, 32) == 0 ? 0 : -1; }
static int ecb(const uint8_t *key, int keylen, const uint8_t in[16], uint8_t out[16], int enc) {
	size_t m = 0; return CCCrypt(enc ? kCCEncrypt : kCCDecrypt, kCCAlgorithmAES, kCCOptionECBMode, key, keylen, NULL, in, 16, out, 16, &m) == 0 ? 0 : -1; }
static int gcm(int enc, const uint8_t key[32], const uint8_t iv[12], const uint8_t *in, size_t n, uint8_t *out, uint8_t tag[16]) {
	return (enc ? CCCryptorGCMOneshotEncrypt(kCCAlgorithmAES, key, 32, iv, 12, NULL, 0, in, n, out, tag, 16)
	            : CCCryptorGCMOneshotDecrypt(kCCAlgorithmAES, key, 32, iv, 12, NULL, 0, in, n, out, tag, 16)) == 0 ? 0 : -1; }
#endif

/* AES key wrap, RFC 3394.  in: n*8 bytes (n >= 2) -> out: n*8 + 8.  Unwrap checks the integrity value. */
static int kw_wrap(const uint8_t *kek, int kl, const uint8_t *in, size_t len, uint8_t *out) {
	if (len < 16 || len % 8) return -1;
	size_t n = len / 8; uint8_t A[8], B[16]; memset(A, 0xA6, 8); memcpy(out + 8, in, len);
	for (int j = 0; j < 6; j++) for (size_t i = 1; i <= n; i++) {
		memcpy(B, A, 8); memcpy(B + 8, out + 8 * i, 8); if (ecb(kek, kl, B, B, 1)) return -1;
		uint64_t t = (uint64_t)n * j + i; for (int k = 0; k < 8; k++) A[k] = B[k] ^ (uint8_t)(t >> (8 * (7 - k)));
		memcpy(out + 8 * i, B + 8, 8); }
	memcpy(out, A, 8); return 0; }
static int kw_unwrap(const uint8_t *kek, int kl, const uint8_t *in, size_t len, uint8_t *out) {
	if (len < 24 || len % 8) return -1;
	size_t n = len / 8 - 1; uint8_t A[8], B[16]; memcpy(A, in, 8); memcpy(out, in + 8, n * 8);
	for (int j = 5; j >= 0; j--) for (size_t i = n; i >= 1; i--) {
		uint64_t t = (uint64_t)n * j + i; for (int k = 0; k < 8; k++) B[k] = A[k] ^ (uint8_t)(t >> (8 * (7 - k)));
		memcpy(B + 8, out + 8 * (i - 1), 8); if (ecb(kek, kl, B, B, 0)) return -1;
		memcpy(A, B, 8); memcpy(out + 8 * (i - 1), B + 8, 8); }
	for (int k = 0; k < 8; k++) if (A[k] != 0xA6) return -1;
	return 0; }

/* ---- the key bag ---- */
#define NCLASS 32
#define MAXBAGS 8
#define ITER 20000
struct bag { int used, locked, has_pass; uuid_t uuid; uint8_t salt[16]; uint32_t gen; uint8_t verify[40];	/* wrapped zero block: tells a right passcode from a wrong one */
	uint8_t wrapped[NCLASS][40]; int have[NCLASS]; uint8_t ck[NCLASS][32]; keybag_type_t type; };
static struct bag bags[MAXBAGS + 1];	/* index 0 = the system bag (session_keybag_handle == device_keybag_handle == 0) */
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
/* where the key store lives: AKS_DIR; else, for root (the system keychain), /var/db/pearos-aks; else, for the user the daemon runs as (the Mac's secd is a per-user agent, its
 * key bag is ~/Library/Keychains/<host uuid>/user.kb), a folder next to the user's keychain database */
static const char *dir(void) {
	static char buf[1024]; const char *d = getenv("AKS_DIR"); struct passwd *pw;
	if (d && *d) return d;
	if (geteuid() != 0 && (pw = getpwuid(geteuid())) != NULL && pw->pw_dir && pw->pw_dir[0] == '/') {
		snprintf(buf, sizeof buf, "%s/Library", pw->pw_dir); mkdir(buf, 0700); snprintf(buf, sizeof buf, "%s/Library/Keychains", pw->pw_dir); mkdir(buf, 0700);	/* the user's own folders, as the database code makes them */
		snprintf(buf, sizeof buf, "%s/Library/Keychains/pearos-aks", pw->pw_dir); return buf;
	}
	return "/var/db/pearos-aks";
}
static struct bag *get(keybag_handle_t h) { return h >= 0 && h <= MAXBAGS && bags[h].used ? &bags[h] : NULL; }

static int derive(struct bag *b, const void *pw, int pwl, uint8_t mk[32]) { return kdf(pw ? pw : "", pw ? (size_t)pwl : 0, b->salt, 16, ITER, mk); }
static int seal_class(struct bag *b, const uint8_t mk[32], int c) { return kw_wrap(mk, 32, b->ck[c], 32, b->wrapped[c]); }
static int make_bag(struct bag *b, const void *pw, int pwl, keybag_type_t type) {
	uint8_t mk[32], z[16] = {0}; memset(b, 0, sizeof *b); b->used = 1; b->type = type; b->has_pass = pw && pwl > 0;
	uuid_generate(b->uuid); if (rnd(b->salt, 16) || derive(b, pw, pwl, mk)) return -1;
	for (int c = 0; c < NCLASS; c++) { if (rnd(b->ck[c], 32) || seal_class(b, mk, c)) return -1; b->have[c] = 1; }
	if (kw_wrap(mk, 32, z, 16, b->verify)) return -1;	/* 24 bytes used */
	b->gen = 1; memset(mk, 0, 32); return 0; }
static int try_unlock(struct bag *b, const void *pw, int pwl) {
	uint8_t mk[32], z[16], t[NCLASS][32]; if (derive(b, pw, pwl, mk)) return kAKSReturnError;
	if (kw_unwrap(mk, 32, b->verify, 24, z)) { memset(mk, 0, 32); return kAKSReturnBadPassword; }
	for (int c = 0; c < NCLASS; c++) if (b->have[c] && kw_unwrap(mk, 32, b->wrapped[c], 40, t[c])) { memset(mk, 0, 32); return kAKSReturnDecodeError; }
	for (int c = 0; c < NCLASS; c++) if (b->have[c]) memcpy(b->ck[c], t[c], 32);
	b->locked = 0; memset(mk, 0, 32); return 0; }

/* file: "PAKS1\0" uuid salt gen type has_pass verify[24] n { class, wrapped[40] } */
static int bag_serialize(struct bag *b, uint8_t **out, int *len) {
	size_t cap = 6 + 16 + 16 + 4 + 4 + 1 + 24 + 1 + NCLASS * 41; uint8_t *p = malloc(cap), *q = p; if (!p) return -1;
	memcpy(q, "PAKS1", 6); q += 6; memcpy(q, b->uuid, 16); q += 16; memcpy(q, b->salt, 16); q += 16; memcpy(q, &b->gen, 4); q += 4;
	uint32_t t = (uint32_t)b->type; memcpy(q, &t, 4); q += 4; *q++ = (uint8_t)b->has_pass; memcpy(q, b->verify, 24); q += 24;
	uint8_t *np = q++; *np = 0; for (int c = 0; c < NCLASS; c++) if (b->have[c]) { *q++ = (uint8_t)c; memcpy(q, b->wrapped[c], 40); q += 40; (*np)++; }
	*out = p; *len = (int)(q - p); return 0; }
static int bag_parse(const uint8_t *d, int len, struct bag *b) {
	if (len < 6 + 16 + 16 + 4 + 4 + 1 + 24 + 1 || memcmp(d, "PAKS1", 6)) return -1;
	memset(b, 0, sizeof *b); b->used = 1; b->locked = 1; d += 6; memcpy(b->uuid, d, 16); d += 16; memcpy(b->salt, d, 16); d += 16; memcpy(&b->gen, d, 4); d += 4;
	uint32_t t; memcpy(&t, d, 4); b->type = (keybag_type_t)t; d += 4; b->has_pass = *d++; memcpy(b->verify, d, 24); d += 24;
	int n = *d++; if (len < 6 + 16 + 16 + 4 + 4 + 1 + 24 + 1 + n * 41) return -1;
	for (int i = 0; i < n; i++) { int c = *d++; if (c >= NCLASS) return -1; memcpy(b->wrapped[c], d, 40); d += 40; b->have[c] = 1; }
	return 0; }
static void path(char *p, size_t n, struct bag *b) { char u[37]; uuid_unparse_lower(b->uuid, u); snprintf(p, n, "%s/%s.bag", dir(), u); }
static void persist_system(void) {	/* the system bag is the one that survives a restart */
	uint8_t *d; int l; char p[1024], tmp[1100]; struct bag *b = &bags[0]; mkdir(dir(), 0700); (void)b;
	if (bag_serialize(b, &d, &l)) return; snprintf(p, sizeof p, "%s/system.bag", dir()); snprintf(tmp, sizeof tmp, "%s.tmp", p);
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600); if (fd >= 0) { if (write(fd, d, l) == l) { fsync(fd); rename(tmp, p); } close(fd); } free(d); }
/* the system bag: loaded from the file, or created without a passcode (the system keychain is protected by the file mode alone, like a Mac without a login passcode) */
static int system_bag(void) {
	if (bags[0].used) return 0;
	char p[1024]; snprintf(p, sizeof p, "%s/system.bag", dir()); int fd = open(p, O_RDONLY);
	if (fd >= 0) { uint8_t buf[2048]; ssize_t n = read(fd, buf, sizeof buf); close(fd);
		if (n > 0 && bag_parse(buf, (int)n, &bags[0]) == 0 && try_unlock(&bags[0], NULL, 0) == 0) return 0; if (n > 0) { memset(&bags[0], 0, sizeof bags[0]); } }
	if (make_bag(&bags[0], NULL, 0, kAppleKeyStoreDeviceBag)) return -1;
	persist_system(); return 0; }
static struct bag *use(keybag_handle_t h) { if (h == 0 && system_bag()) return NULL; return get(h); }

#define LOCK pthread_mutex_lock(&mu)
#define UNLOCK pthread_mutex_unlock(&mu)
aks_return aks_get_lock_state(keybag_handle_t h, keybag_state_t *s) { LOCK; struct bag *b = use(h); aks_return r = kAKSReturnBadArgument;
	if (b && s) { *s = (b->locked ? keybag_state_locked : keybag_state_unlocked) | (b->has_pass ? 0 : keybag_state_no_pin) | keybag_state_been_unlocked; r = 0; } UNLOCK; return r; }
aks_return aks_lock_bag(keybag_handle_t h) { LOCK; struct bag *b = use(h); aks_return r = kAKSReturnBadArgument;
	if (b) { b->locked = 1; for (int c = 0; c < NCLASS; c++) memset(b->ck[c], 0, 32); r = 0; } UNLOCK; return r; }
aks_return aks_unlock_bag(keybag_handle_t h, const void *pw, int l) { LOCK; struct bag *b = use(h); aks_return r = b ? try_unlock(b, pw, l) : kAKSReturnBadArgument; UNLOCK; return r; }
aks_return aks_create_bag(const void *pw, int l, keybag_type_t type, keybag_handle_t *h) { LOCK; aks_return r = kAKSReturnBadArgument;
	if (h) for (int i = 1; i <= MAXBAGS; i++) if (!bags[i].used) { r = make_bag(&bags[i], pw, l, type) ? kAKSReturnError : 0; if (!r) *h = i; break; } UNLOCK; return r; }
aks_return aks_save_bag(keybag_handle_t h, void **data, int *len) { LOCK; struct bag *b = use(h); aks_return r = kAKSReturnBadArgument;
	if (b && data && len) r = bag_serialize(b, (uint8_t **)data, len) ? kAKSReturnError : 0; UNLOCK; return r; }
aks_return aks_load_bag(const void *data, int len, keybag_handle_t *h) { LOCK; aks_return r = kAKSReturnDecodeError;
	if (h) for (int i = 1; i <= MAXBAGS; i++) if (!bags[i].used) { if (bag_parse(data, len, &bags[i]) == 0) { *h = i; r = 0; } break; } UNLOCK; return r; }
aks_return aks_unload_bag(keybag_handle_t h) { LOCK; aks_return r = kAKSReturnBadArgument; if (h > 0 && get(h)) { memset(&bags[h], 0, sizeof bags[h]); r = 0; } UNLOCK; return r; }
aks_return aks_invalidate_bag(const void *data, int len) { (void)data; (void)len; return 0; }
aks_return aks_change_secret(keybag_handle_t h, const void *op, int ol, const void *np, int nl, const void *a, int bb, const void *c) { (void)a; (void)bb; (void)c;
	LOCK; struct bag *b = use(h); aks_return r = kAKSReturnBadArgument;
	if (b && (r = try_unlock(b, op, ol)) == 0) { uint8_t mk[32], z[16] = {0}; b->has_pass = np && nl > 0; r = kAKSReturnError;
		if (!rnd(b->salt, 16) && !derive(b, np, nl, mk)) { r = 0; for (int i = 0; i < NCLASS; i++) if (b->have[i] && seal_class(b, mk, i)) r = kAKSReturnError;
			if (!r && kw_wrap(mk, 32, z, 16, b->verify)) r = kAKSReturnError; if (!r) { b->gen++; if (h == 0) persist_system(); } } memset(mk, 0, 32); } UNLOCK; return r; }
aks_return aks_get_bag_uuid(keybag_handle_t h, uuid_t u) { LOCK; struct bag *b = use(h); aks_return r = kAKSReturnBadArgument; if (b) { uuid_copy(u, b->uuid); r = 0; } UNLOCK; return r; }
aks_return aks_generation(keybag_handle_t h, generation_option_t o, uint32_t *g) { LOCK; struct bag *b = use(h); aks_return r = kAKSReturnBadArgument;
	if (b && g) { if (o == generation_current || o == generation_noop) { *g = b->gen; r = 0; } } UNLOCK; return r; }
aks_return aks_assert_hold(keybag_handle_t h, uint32_t t, uint64_t to) { (void)h; (void)t; (void)to; return 0; }
aks_return aks_assert_drop(keybag_handle_t h, uint32_t t) { (void)h; (void)t; return 0; }

/* wrap / unwrap a key with a class key.  Items are wrapped under classes 6..13; every class is open once the bag is unlocked. */
static int class_ok(struct bag *b, keyclass_t c) { return c >= 0 && c < NCLASS && b->have[c]; }
aks_return aks_wrap_key(const void *key, int ks, keyclass_t kc, keybag_handle_t h, void *out, int *os, keyclass_t *co) {
	LOCK; struct bag *b = use(h); aks_return r = kAKSReturnBadArgument;
	if (b && key && out && os && ks >= 16 && ks % 8 == 0 && class_ok(b, kc)) {
		if (b->locked) r = kAKSReturnNotReady; else if (*os < ks + 8) r = kAKSReturnBadArgument;
		else if (kw_wrap(b->ck[kc], 32, key, ks, out)) r = kAKSReturnError; else { *os = ks + 8; if (co) *co = kc; r = 0; } } UNLOCK; return r; }
aks_return aks_unwrap_key(const void *wk, int ws, keyclass_t kc, keybag_handle_t h, void *out, int *os) {
	LOCK; struct bag *b = use(h); aks_return r = kAKSReturnBadArgument;
	if (b && wk && out && os && ws >= 24 && ws % 8 == 0 && class_ok(b, kc)) {
		if (b->locked) r = kAKSReturnNotReady; else if (*os < ws - 8) r = kAKSReturnBadArgument;
		else if (kw_unwrap(b->ck[kc], 32, wk, ws, out)) r = kAKSReturnDecodeError; else { *os = ws - 8; r = 0; } } UNLOCK; return r; }

/* backup bags are not kept here */
aks_return aks_kc_backup_open_keybag(const uint8_t *d, size_t l, const uint8_t *s, size_t sl, keybag_handle_t *h, struct backup_keypair *k) { (void)d; (void)l; (void)s; (void)sl; (void)h; (void)k; return kAKSReturnNotFound; }
aks_return aks_kc_backup_wrap_key(keybag_handle_t h, const void *k, size_t ks, uint8_t *w, size_t *ws) { (void)h; (void)k; (void)ks; (void)w; (void)ws; return kAKSReturnNotFound; }
aks_return aks_kc_backup_unwrap_key(const struct backup_keypair *k, const uint8_t *w, size_t ws, uint8_t *o, size_t *os) { (void)k; (void)w; (void)ws; (void)o; (void)os; return kAKSReturnNotFound; }
aks_return aks_kc_backup_get_uuid(keybag_handle_t h, uuid_t u) { return aks_get_bag_uuid(h, u); }

/* ---- reference keys: a symmetric key whose blob (class, 32-byte key sealed under the class key with AES-KW) is kept in the item and turns back into the key ---- */
struct aks_ref_key { keybag_handle_t bag; keyclass_t cls; uint8_t key[32]; uint8_t blob[1 + 40]; };
int aks_ref_key_create(keybag_handle_t h, keyclass_t kc, aks_key_type_t type, const uint8_t *p, size_t pl, aks_ref_key_t *out) {
	(void)p; (void)pl; if (type != key_type_sym || !out) return kAKSReturnBadArgument;
	LOCK; struct bag *b = use(h); int r = kAKSReturnBadArgument;
	if (b && class_ok(b, kc)) { if (b->locked) r = kAKSReturnNotReady; else { struct aks_ref_key *k = calloc(1, sizeof *k); r = kAKSReturnError;
		if (k && !rnd(k->key, 32) && !kw_wrap(b->ck[kc], 32, k->key, 32, k->blob + 1)) { k->bag = h; k->cls = kc; k->blob[0] = (uint8_t)kc; *out = k; r = 0; } else free(k); } } UNLOCK; return r; }
int aks_ref_key_create_with_blob(keybag_handle_t h, const uint8_t *blob, size_t bl, aks_ref_key_t *out) {
	if (!blob || bl != 41 || !out) return kAKSReturnDecodeError;
	LOCK; struct bag *b = use(h); int r = kAKSReturnBadArgument;
	if (b && class_ok(b, blob[0])) { if (b->locked) r = kAKSReturnNotReady; else { struct aks_ref_key *k = calloc(1, sizeof *k); r = kAKSReturnError;
		if (k) { if (kw_unwrap(b->ck[blob[0]], 32, blob + 1, 40, k->key)) { free(k); r = kAKSReturnDecodeError; } else { k->bag = h; k->cls = blob[0]; memcpy(k->blob, blob, 41); *out = k; r = 0; } } } } UNLOCK; return r; }
int aks_ref_key_free(aks_ref_key_t *h) { if (h && *h) { memset(*h, 0, sizeof **h); free(*h); *h = NULL; } return 0; }
const uint8_t *aks_ref_key_get_blob(aks_ref_key_t k, size_t *l) { if (!k) return NULL; if (l) *l = 41; return k->blob; }
const uint8_t *aks_ref_key_get_external_data(aks_ref_key_t k, size_t *l) { (void)k; if (l) *l = 0; return NULL; }
const uint8_t *aks_ref_key_get_public_key(aks_ref_key_t k, size_t *l) { (void)k; if (l) *l = 0; return NULL; }
/* AES-256-GCM: out = iv(12) | ciphertext | tag(16) */
int aks_ref_key_encrypt(aks_ref_key_t k, const uint8_t *p, size_t pl, const void *in, size_t n, void **out, size_t *on) {
	(void)p; (void)pl; if (!k || !out || !on) return kAKSReturnBadArgument; uint8_t *o = malloc(12 + n + 16); if (!o) return kAKSReturnError;
	if (rnd(o, 12) || gcm(1, k->key, o, in, n, o + 12, o + 12 + n)) { free(o); return kAKSReturnError; } *out = o; *on = 12 + n + 16; return 0; }
int aks_ref_key_decrypt(aks_ref_key_t k, const uint8_t *p, size_t pl, const void *in, size_t n, void **out, size_t *on) {
	(void)p; (void)pl; if (!k || !out || !on || n < 28) return kAKSReturnBadArgument; const uint8_t *i = in; size_t m = n - 28; uint8_t *o = malloc(m ? m : 1); uint8_t tag[16];
	if (!o) return kAKSReturnError; memcpy(tag, i + 12 + m, 16); if (gcm(0, k->key, i, i + 12, m, o, tag)) { free(o); return kAKSReturnDecodeError; } *out = o; *on = m; return 0; }
int aks_ref_key_wrap(aks_ref_key_t k, const uint8_t *p, size_t pl, const void *in, size_t n, void **out, size_t *on) {
	(void)p; (void)pl; if (!k || !out || !on || n < 16 || n % 8) return kAKSReturnBadArgument; uint8_t *o = malloc(n + 8); if (!o) return kAKSReturnError;
	if (kw_wrap(k->key, 32, in, n, o)) { free(o); return kAKSReturnError; } *out = o; *on = n + 8; return 0; }
int aks_ref_key_unwrap(aks_ref_key_t k, const uint8_t *p, size_t pl, const void *in, size_t n, void **out, size_t *on) {
	(void)p; (void)pl; if (!k || !out || !on || n < 24 || n % 8) return kAKSReturnBadArgument; uint8_t *o = malloc(n); if (!o) return kAKSReturnError;
	if (kw_unwrap(k->key, 32, in, n, o)) { free(o); return kAKSReturnDecodeError; } *out = o; *on = n - 8; return 0; }
int aks_ref_key_delete(aks_ref_key_t k, const uint8_t *p, size_t pl) { (void)k; (void)p; (void)pl; return 0; }
void aks_dealloc(void *p, size_t len) { if (p) { memset(p, 0, len); free(p); } }
/* operation parameters are carried as DER by Apple; here they are only passed through (nothing in the key store reads them) */
struct aks_params { uint8_t *der; size_t len; };
aks_params_t aks_params_create(const uint8_t *der, size_t len) { struct aks_params *p = calloc(1, sizeof *p); if (p && der && len) { p->der = malloc(len); if (p->der) { memcpy(p->der, der, len); p->len = len; } } return p; }
int aks_params_free(aks_params_t *p) { if (p && *p) { free((*p)->der); free(*p); *p = NULL; } return 0; }
int aks_params_set_data(aks_params_t p, aks_params_key_t k, const void *d, size_t l) { (void)p; (void)k; (void)d; (void)l; return 0; }
int aks_params_get_der(aks_params_t p, uint8_t **der, size_t *len) { if (!p || !der || !len) return kAKSReturnBadArgument; *der = p->len ? malloc(p->len) : NULL; if (p->len && !*der) return kAKSReturnError; if (p->len) memcpy(*der, p->der, p->len); *len = p->len; return 0; }
int aks_operation_optional_params(const uint8_t *ag, size_t agl, const uint8_t *ed, size_t edl, const void *acm, int acml, void **params, size_t *pl) {
	(void)ag; (void)agl; (void)ed; (void)edl; (void)acm; (void)acml; if (params) *params = NULL; if (pl) *pl = 0; return 0; }
#ifdef AKS_OPENSSL
int aks_selftest_kw(const uint8_t *kek, int kl, const uint8_t *in, size_t n, uint8_t *out) { return kw_wrap(kek, kl, in, n, out); }
#endif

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
#include <openssl/hmac.h>
static void uuid_generate(uuid_t u) { RAND_bytes(u, 16); u[6] = (u[6] & 0x0f) | 0x40; u[8] = (u[8] & 0x3f) | 0x80; }
static void uuid_copy(uuid_t d, const uuid_t s) { memcpy(d, s, 16); }
static void uuid_unparse_lower(const uuid_t u, char *o) { snprintf(o, 37, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", u[0],u[1],u[2],u[3],u[4],u[5],u[6],u[7],u[8],u[9],u[10],u[11],u[12],u[13],u[14],u[15]); }
static int rnd(void *p, size_t n) { return RAND_bytes(p, (int)n) == 1 ? 0 : -1; }
static int kdf(const void *pw, size_t pwl, const uint8_t *salt, size_t sl, uint32_t it, uint8_t *out) {
	return PKCS5_PBKDF2_HMAC(pw, (int)pwl, salt, (int)sl, (int)it, EVP_sha1(), 32, out) == 1 ? 0 : -1; }
static int hmac_sha1(const uint8_t *key, size_t kl, const uint8_t *d, size_t n, uint8_t out[20]) { unsigned l = 20; return HMAC(EVP_sha1(), key, (int)kl, d, n, out, &l) ? 0 : -1; }
static int cbc(int enc, const uint8_t key[32], const uint8_t iv[16], const uint8_t *in, size_t n, uint8_t *out) {	/* AES-256-CBC, no padding */
	EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l = 0, l2 = 0, ok; if (!c) return -1;
	ok = EVP_CipherInit_ex(c, EVP_aes_256_cbc(), NULL, key, iv, enc) == 1 && (EVP_CIPHER_CTX_set_padding(c, 0), EVP_CipherUpdate(c, out, &l, in, (int)n) == 1) && EVP_CipherFinal_ex(c, out + l, &l2) == 1;
	EVP_CIPHER_CTX_free(c); return ok ? 0 : -1; }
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
	return CCKeyDerivationPBKDF(2 /*kCCPBKDF2*/, pw, pwl, salt, sl, 1 /*kCCPRFHmacAlgSHA1*/, it, out, 32) == 0 ? 0 : -1; }
void CCHmac(uint32_t alg, const void *key, size_t kl, const void *data, size_t dl, void *macOut);
static int hmac_sha1(const uint8_t *key, size_t kl, const uint8_t *d, size_t n, uint8_t out[20]) { CCHmac(0 /*kCCHmacAlgSHA1*/, key, kl, d, n, out); return 0; }
static int cbc(int enc, const uint8_t key[32], const uint8_t iv[16], const uint8_t *in, size_t n, uint8_t *out) {	/* AES-256-CBC, no padding */
	size_t m = 0; return CCCrypt(enc ? kCCEncrypt : kCCDecrypt, kCCAlgorithmAES, 0, key, 32, iv, in, n, out, n, &m) == 0 ? 0 : -1; }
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


/* X25519 (RFC 7748), the ladder of the public-domain TweetNaCl: the public key of the asymmetric class 2 */
typedef int64_t gf[16];
static void gf_car(gf o) { for (int i = 0; i < 16; i++) { o[i] += (1LL << 16); int64_t c = o[i] >> 16; o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15); o[i] -= c << 16; } }
static void gf_sel(gf p, gf q, int b) { int64_t c = ~(int64_t)(b - 1); for (int i = 0; i < 16; i++) { int64_t t = c & (p[i] ^ q[i]); p[i] ^= t; q[i] ^= t; } }
static void gf_pack(uint8_t *o, const gf n) { int i, j, b; gf m, t; for (i = 0; i < 16; i++) t[i] = n[i]; gf_car(t); gf_car(t); gf_car(t);
	for (j = 0; j < 2; j++) { m[0] = t[0] - 0xffed; for (i = 1; i < 15; i++) { m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1); m[i - 1] &= 0xffff; } m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1); b = (m[15] >> 16) & 1; m[14] &= 0xffff; gf_sel(t, m, 1 - b); }
	for (i = 0; i < 16; i++) { o[2 * i] = t[i] & 0xff; o[2 * i + 1] = (uint8_t)(t[i] >> 8); } }
static void gf_unpack(gf o, const uint8_t *n) { for (int i = 0; i < 16; i++) o[i] = n[2 * i] + ((int64_t)n[2 * i + 1] << 8); o[15] &= 0x7fff; }
static void gf_add(gf o, const gf a, const gf b) { for (int i = 0; i < 16; i++) o[i] = a[i] + b[i]; }
static void gf_sub(gf o, const gf a, const gf b) { for (int i = 0; i < 16; i++) o[i] = a[i] - b[i]; }
static void gf_mul(gf o, const gf a, const gf b) { int64_t t[31]; int i, j; for (i = 0; i < 31; i++) t[i] = 0; for (i = 0; i < 16; i++) for (j = 0; j < 16; j++) t[i + j] += a[i] * b[j];
	for (i = 0; i < 15; i++) t[i] += 38 * t[i + 16]; for (i = 0; i < 16; i++) o[i] = t[i]; gf_car(o); gf_car(o); }
static void gf_inv(gf o, const gf i) { gf c; int a; for (a = 0; a < 16; a++) c[a] = i[a]; for (a = 253; a >= 0; a--) { gf_mul(c, c, c); if (a != 2 && a != 4) gf_mul(c, c, i); } for (a = 0; a < 16; a++) o[a] = c[a]; }
static void x25519(uint8_t q[32], const uint8_t n[32], const uint8_t p[32]) {
	uint8_t z[32]; int64_t r, i; gf x, a, b, c, d, e, f; static const gf c121665 = { 0xDB41, 1 };
	for (i = 0; i < 31; i++) z[i] = n[i]; z[31] = (n[31] & 127) | 64; z[0] &= 248; gf_unpack(x, p);
	for (i = 0; i < 16; i++) { b[i] = x[i]; d[i] = a[i] = c[i] = 0; } a[0] = d[0] = 1;
	for (i = 254; i >= 0; --i) { r = (z[i >> 3] >> (i & 7)) & 1; gf_sel(a, b, (int)r); gf_sel(c, d, (int)r); gf_add(e, a, c); gf_sub(a, a, c); gf_add(c, b, d); gf_sub(b, b, d); gf_mul(d, e, e); gf_mul(f, a, a);
		gf_mul(a, c, a); gf_mul(c, b, e); gf_add(e, a, c); gf_sub(a, a, c); gf_mul(b, a, a); gf_sub(c, d, f); gf_mul(a, c, c121665); gf_add(a, a, d); gf_mul(c, c, a); gf_mul(a, d, f); gf_mul(d, b, x); gf_mul(b, e, e); gf_sel(a, b, (int)r); gf_sel(c, d, (int)r); }
	gf_inv(c, c); gf_mul(a, a, c); gf_pack(q, a); }
static void x25519_base(uint8_t pub[32], const uint8_t priv[32]) { uint8_t base[32] = { 9 }; x25519(pub, priv, base); }
#ifdef AKS_OPENSSL
void aks_selftest_x25519(uint8_t q[32], const uint8_t n[32], const uint8_t p[32]) { x25519(q, n, p); }
#endif

/* ---- the key bag: Apple's format ----
 * user.kb of a Mac (observed on macOS 26.7.2, evidence in docs SECURITYD.md): "DATA" { VERS 5, TYPE, UUID, HMCK[40], WRAP 1, SALT[20], ITER 100000, GRCE, CFGF, USID, GRID,
 * then per class: UUID, CLAS, WRAP, KTYP, WPKY[40 or 32] (+ PBKY[32] for the asymmetric class 2) } then "SIGN"[20]; every tag is 4 characters, a 32 bit big-endian length, the value.
 * The classes are 1, 2, 3, 5..12; WRAP 3 = wrapped by the passcode key and by the device (UID) key, WRAP 1 = by the device key alone (classes 8 and 11, the "always" classes).
 * The passcode key is PBKDF2-HMAC-SHA1(passcode, SALT, ITER) tangled with the device key; a class key is AES-CBC(device key) and, with WRAP 2, AES key wrapped (RFC 3394) under
 * the passcode key; HMCK is the HMAC key wrapped the same way and SIGN is HMAC-SHA1 over the DATA contents.  What a Mac does with its hardware UID, this does with a 32 byte device
 * key from a file (uid.key): the tangling steps and SIGN's input are the public description of the iOS key bag, not checked against a Mac (its UID is not readable). */
#define NCLASS 32
#define MAXBAGS 8
#define ITER 100000
#define KB_VERSION 5
struct kbclass { int have, wrap, ktyp, wl, haspb; uint8_t uuid[16], wpky[40], pbky[32]; };
struct bag { int used, locked, has_pass, hk_ok, rawlen; uuid_t uuid; uint8_t salt[20], hmck[40], usid[16], hk[32], sign[20], *raw; uint32_t iter, gen; keybag_type_t type; struct kbclass cl[NCLASS]; uint8_t ck[NCLASS][32]; };
static struct bag bags[MAXBAGS + 1];	/* index 0 = the system bag (session_keybag_handle == device_keybag_handle == 0) */
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static const int kb_classes[] = { 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12 };
#define KB_NCLASSES ((int)(sizeof kb_classes / sizeof kb_classes[0]))
static int kb_wrapbits(int c) { return c == 8 || c == 11 ? 1 : 3; }
/* where the key store lives: AKS_DIR; else, for root (the system keychain), /var/db/pearos-aks; else, for the user the daemon runs as (the Mac's secd is a per-user agent), a folder next
 * to the user's keychain folder for the device key */
static const char *dir(void) {
	static char buf[1024]; const char *d = getenv("AKS_DIR"); struct passwd *pw;
	if (d && *d) return d;
	if (geteuid() != 0 && (pw = getpwuid(geteuid())) != NULL && pw->pw_dir && pw->pw_dir[0] == '/') {
		snprintf(buf, sizeof buf, "%s/Library", pw->pw_dir); mkdir(buf, 0700); snprintf(buf, sizeof buf, "%s/Library/Keychains", pw->pw_dir); mkdir(buf, 0700);	/* the user's own folders, as the database code makes them */
		snprintf(buf, sizeof buf, "%s/Library/Keychains/pearos-aks", pw->pw_dir); return buf;
	}
	return "/var/db/pearos-aks";
}
/* the folder of the key bag file: the one of keychain-2.db (~/Library/Keychains/<host uuid>, where a Mac has user.kb) for a user, else dir() */
static const char *kbdir(void) {
#ifndef AKS_OPENSSL
	static char buf[1024]; struct passwd *pw; const char *d = getenv("AKS_DIR");
	extern int gethostuuid(uuid_t, const struct timespec *);
	uuid_t hu; struct timespec to = { 30, 0 }; char us[37];
	if ((!d || !*d) && geteuid() != 0 && (pw = getpwuid(geteuid())) != NULL && pw->pw_dir && pw->pw_dir[0] == '/' && gethostuuid(hu, &to) == 0) {
		uuid_unparse_upper(hu, us); snprintf(buf, sizeof buf, "%s/Library/Keychains/%s", pw->pw_dir, us); mkdir(buf, 0700); return buf; }
#endif
	return dir(); }
/* system_keychain_handle (securityd_system's keybag, compat/libaks.h) is the system bag too: slot 1 is not used for created bags */
static struct bag *get(keybag_handle_t h) { if (h == system_keychain_handle) h = 0; return h >= 0 && h <= MAXBAGS && bags[h].used ? &bags[h] : NULL; }
static void bag_free(struct bag *b) { free(b->raw); memset(b, 0, sizeof *b); }

/* the device key: 32 random bytes in uid.key (0600), made on first use; the "key 0x835" of the key bag is AES-256-ECB of 16 bytes 0x01 under it, twice */
static int devkey(uint8_t out[32]) {
	static uint8_t cached[32]; static int have;
	if (!have) { uint8_t uid[32], one[16]; char p[1100], q[1100]; snprintf(q, sizeof q, "%s/uid.key", dir());
		int fd = open(q, O_RDONLY); ssize_t n = fd >= 0 ? read(fd, uid, 32) : -1; if (fd >= 0) close(fd);
		if (n != 32) { if (rnd(uid, 32)) return -1; mkdir(dir(), 0700); snprintf(p, sizeof p, "%s/uid.key.%d", dir(), (int)getpid()); fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600);
			if (fd < 0 || write(fd, uid, 32) != 32) { if (fd >= 0) close(fd); return -1; } fsync(fd); close(fd);
			if (link(p, q) != 0) { unlink(p); fd = open(q, O_RDONLY); if (fd < 0 || read(fd, uid, 32) != 32) { if (fd >= 0) close(fd); return -1; } close(fd); } else unlink(p); }
		memset(one, 1, 16); if (ecb(uid, 32, one, cached, 1) || ecb(uid, 32, one, cached + 16, 1)) return -1; have = 1; memset(uid, 0, 32); }
	memcpy(out, cached, 32); return 0; }
static int cbc32(const uint8_t key[32], const uint8_t in[32], uint8_t out[32], int enc) { uint8_t iv[16] = {0}; return cbc(enc, key, iv, in, 32, out); }	/* AES-256-CBC, zero IV, no padding */
static int passkey(struct bag *b, const void *pw, int pwl, uint8_t pk[32]) {	/* PBKDF2-HMAC-SHA1, then the device key */
	uint8_t dk[32], t[32]; if (kdf(pw ? pw : "", pw ? (size_t)pwl : 0, b->salt, 20, b->iter, t) || devkey(dk)) return -1; int r = cbc32(dk, t, pk, 1); memset(dk, 0, 32); memset(t, 0, 32); return r; }
static int seal_class(struct bag *b, const uint8_t pk[32], int c) {
	struct kbclass *k = &b->cl[c]; uint8_t inner[32], dk[32];
	if (k->wrap & 1) { if (devkey(dk) || cbc32(dk, b->ck[c], inner, 1)) return -1; memset(dk, 0, 32); } else memcpy(inner, b->ck[c], 32);
	if (k->wrap & 2) { k->wl = 40; return kw_wrap(pk, 32, inner, 32, k->wpky); } k->wl = 32; memcpy(k->wpky, inner, 32); return 0; }
static int unseal_class(struct bag *b, const uint8_t pk[32], int c, uint8_t out[32]) {
	struct kbclass *k = &b->cl[c]; uint8_t inner[32], dk[32];
	if (k->wrap & 2) { if (k->wl != 40 || kw_unwrap(pk, 32, k->wpky, 40, inner)) return -1; } else { if (k->wl != 32) return -1; memcpy(inner, k->wpky, 32); }
	if (k->wrap & 1) { if (devkey(dk) || cbc32(dk, inner, out, 0)) return -1; memset(dk, 0, 32); } else memcpy(out, inner, 32); return 0; }
static int seal_all(struct bag *b, const void *pw, int pwl) {	/* a new HMAC key (HMCK) and the class blocks, under the passcode and the salt in b */
	uint8_t pk[32]; if (passkey(b, pw, pwl, pk) || rnd(b->hk, 32) || kw_wrap(pk, 32, b->hk, 32, b->hmck)) return -1; b->hk_ok = 1;
	for (int c = 0; c < NCLASS; c++) if (b->cl[c].have && seal_class(b, pk, c)) return -1; memset(pk, 0, 32); free(b->raw); b->raw = NULL; b->rawlen = 0; return 0; }
static int make_bag(struct bag *b, const void *pw, int pwl, keybag_type_t type) {
	memset(b, 0, sizeof *b); b->used = 1; b->type = type; b->has_pass = pw && pwl > 0; b->iter = ITER; uuid_generate(b->uuid); uuid_generate(b->usid);
	if (rnd(b->salt, 20)) return -1;
	for (int i = 0; i < KB_NCLASSES; i++) { int c = kb_classes[i]; struct kbclass *k = &b->cl[c]; k->have = 1; k->wrap = kb_wrapbits(c); k->ktyp = c == 2; uuid_generate(k->uuid);
		if (rnd(b->ck[c], 32)) return -1; if (k->ktyp) { x25519_base(k->pbky, b->ck[c]); k->haspb = 1; } }
	if (seal_all(b, pw, pwl)) return -1; b->gen = 1; return 0; }
static int try_unlock(struct bag *b, const void *pw, int pwl) {
	uint8_t pk[32], hk[32], t[NCLASS][32]; if (passkey(b, pw, pwl, pk)) return kAKSReturnError;
	if (kw_unwrap(pk, 32, b->hmck, 40, hk)) { memset(pk, 0, 32); return kAKSReturnBadPassword; }	/* the integrity check of the key wrap tells a wrong passcode */
	if (b->raw) { uint8_t sg[20]; if (hmac_sha1(hk, 32, b->raw, (size_t)b->rawlen, sg) || memcmp(sg, b->sign, 20)) { memset(pk, 0, 32); return kAKSReturnDecodeError; } }	/* SIGN */
	for (int c = 0; c < NCLASS; c++) if (b->cl[c].have && unseal_class(b, pk, c, t[c])) { memset(pk, 0, 32); return kAKSReturnDecodeError; }
	for (int c = 0; c < NCLASS; c++) if (b->cl[c].have) memcpy(b->ck[c], t[c], 32);
	memcpy(b->hk, hk, 32); b->hk_ok = 1; b->locked = 0; memset(pk, 0, 32); memset(hk, 0, 32); memset(t, 0, sizeof t); return 0; }

static uint8_t *tag_put(uint8_t *q, const char *t, const void *v, uint32_t l) { memcpy(q, t, 4); q[4] = l >> 24; q[5] = l >> 16; q[6] = l >> 8; q[7] = l; if (l) memcpy(q + 8, v, l); return q + 8 + l; }
static uint8_t *tag_u32(uint8_t *q, const char *t, uint32_t v) { uint8_t b[4] = { v >> 24, v >> 16, v >> 8, v }; return tag_put(q, t, b, 4); }
static int bag_serialize(struct bag *b, uint8_t **out, int *len) {
	size_t cap = 8 + 600 + (size_t)NCLASS * 200 + 28; uint8_t *p = malloc(cap), *q, *body; if (!p) return -1;
	body = p + 8; q = body; q = tag_u32(q, "VERS", KB_VERSION); q = tag_u32(q, "TYPE", (uint32_t)b->type); q = tag_put(q, "UUID", b->uuid, 16); q = tag_put(q, "HMCK", b->hmck, 40); q = tag_u32(q, "WRAP", 1);
	q = tag_put(q, "SALT", b->salt, 20); q = tag_u32(q, "ITER", b->iter); q = tag_u32(q, "GRCE", 0x7fffffff); { uint8_t cfg[8] = { 0, 0, 0, 0, 0, 0, 0, (uint8_t)(b->has_pass ? 1 : 0) }; q = tag_put(q, "CFGF", cfg, 8); }
	q = tag_put(q, "USID", b->usid, 16); { uint8_t gr[16] = {0}; q = tag_put(q, "GRID", gr, 16); }
	for (int c = 0; c < NCLASS; c++) { struct kbclass *k = &b->cl[c]; if (!k->have) continue;
		q = tag_put(q, "UUID", k->uuid, 16); q = tag_u32(q, "CLAS", (uint32_t)c); q = tag_u32(q, "WRAP", (uint32_t)k->wrap); q = tag_u32(q, "KTYP", (uint32_t)k->ktyp); q = tag_put(q, "WPKY", k->wpky, (uint32_t)k->wl);
		if (k->haspb) q = tag_put(q, "PBKY", k->pbky, 32); }
	uint32_t bl = (uint32_t)(q - body); memcpy(p, "DATA", 4); p[4] = bl >> 24; p[5] = bl >> 16; p[6] = bl >> 8; p[7] = bl;
	if (b->hk_ok) { if (hmac_sha1(b->hk, 32, body, bl, b->sign)) { free(p); return -1; } }	/* signed when the HMAC key is known (created or unlocked); a loaded locked bag keeps the SIGN it came with */
	q = tag_put(q, "SIGN", b->sign, 20); *out = p; *len = (int)(q - p); return 0; }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static int bag_parse(const uint8_t *d, int len, struct bag *b) {
	if (len < 8 + 28 || memcmp(d, "DATA", 4)) return -1;
	uint32_t bl = rd32(d + 4); if (bl > (uint32_t)len - 8 || (uint32_t)len - 8 - bl < 28 || memcmp(d + 8 + bl, "SIGN", 4) || rd32(d + 8 + bl + 4) != 20) return -1;
	memset(b, 0, sizeof *b); b->used = 1; b->locked = 1; memcpy(b->sign, d + 8 + bl + 8, 20); b->raw = malloc(bl ? bl : 1); if (!b->raw) { b->used = 0; return -1; } memcpy(b->raw, d + 8, bl); b->rawlen = (int)bl;
	struct kbclass t; int tin = 0, cidx = -1, vers = 0, nuuid = 0, i; const uint8_t *p = d + 8, *end = d + 8 + bl; memset(&t, 0, sizeof t);
#define COMMIT() do { if (tin) { if (cidx < 1 || cidx >= NCLASS || !t.wl) goto bad; t.have = 1; b->cl[cidx] = t; } memset(&t, 0, sizeof t); tin = 0; cidx = -1; } while (0)
	while (p + 8 <= end) { uint32_t l = rd32(p + 4); const uint8_t *v = p + 8; if (l > (uint32_t)(end - v)) goto bad;
		if (!memcmp(p, "VERS", 4)) { if (l != 4 || rd32(v) != KB_VERSION) goto bad; vers = 1; }
		else if (!memcmp(p, "TYPE", 4) && l == 4) b->type = (keybag_type_t)rd32(v);
		else if (!memcmp(p, "UUID", 4) && l == 16) { if (nuuid++ == 0) memcpy(b->uuid, v, 16); else { COMMIT(); tin = 1; memcpy(t.uuid, v, 16); } }
		else if (!memcmp(p, "HMCK", 4) && l == 40) memcpy(b->hmck, v, 40);
		else if (!memcmp(p, "SALT", 4) && l == 20) memcpy(b->salt, v, 20);
		else if (!memcmp(p, "ITER", 4) && l == 4) b->iter = rd32(v);
		else if (!memcmp(p, "USID", 4) && l == 16) memcpy(b->usid, v, 16);
		else if (!memcmp(p, "CFGF", 4) && l == 8) b->has_pass = v[7] & 1;
		else if (!memcmp(p, "CLAS", 4) && l == 4 && tin) cidx = (int)rd32(v);
		else if (!memcmp(p, "WRAP", 4) && l == 4 && tin) t.wrap = (int)rd32(v);
		else if (!memcmp(p, "KTYP", 4) && l == 4 && tin) t.ktyp = (int)rd32(v);
		else if (!memcmp(p, "WPKY", 4) && (l == 40 || l == 32) && tin) { memcpy(t.wpky, v, l); t.wl = (int)l; }
		else if (!memcmp(p, "PBKY", 4) && l == 32 && tin) { memcpy(t.pbky, v, 32); t.haspb = 1; }
		p += 8 + l; }
	COMMIT();
	if (!vers || !b->iter || b->iter > 10000000) goto bad;
	for (i = 0; i < NCLASS; i++) if (b->cl[i].have) return 0;
bad: bag_free(b); return -1; }
#if defined(SECURITYD_SYSTEM) && SECURITYD_SYSTEM
static const char *kbname(void) { return "system-keychain.kb"; }	/* securityd_system: the key bag of the system keychain, not the one of root's own keychain */
#else
static const char *kbname(void) { return getuid() == 0 && !getenv("AKS_DIR") ? "system.kb" : "user.kb"; }
#endif
static void persist_system(void) {	/* the system bag is the one that survives a restart */
	uint8_t *d; int l; char p[1100], tmp[1200]; struct bag *b = &bags[0]; mkdir(kbdir(), 0700);
	if (bag_serialize(b, &d, &l)) return; snprintf(p, sizeof p, "%s/%s", kbdir(), kbname()); snprintf(tmp, sizeof tmp, "%s.tmp", p);
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600); if (fd >= 0) { if (write(fd, d, l) == l) { fsync(fd); rename(tmp, p); } close(fd); } free(d); }
/* the system bag: loaded from the file, or created without a passcode (the system keychain is protected by the file mode alone, like a Mac without a login passcode) */
static int system_bag(void) {
	if (bags[0].used) return 0;
	char p[1100]; snprintf(p, sizeof p, "%s/%s", kbdir(), kbname()); int fd = open(p, O_RDONLY);
	if (fd >= 0) { uint8_t buf[4096]; ssize_t n = read(fd, buf, sizeof buf); close(fd);
		if (n > 0 && bag_parse(buf, (int)n, &bags[0]) == 0) { if (try_unlock(&bags[0], NULL, 0) == 0) return 0; bag_free(&bags[0]); } }
	if (make_bag(&bags[0], NULL, 0, kAppleKeyStoreDeviceBag)) return -1;
	persist_system(); return 0; }
static struct bag *use(keybag_handle_t h) { if ((h == 0 || h == system_keychain_handle) && system_bag()) return NULL; return get(h); }

#define LOCK pthread_mutex_lock(&mu)
#define UNLOCK pthread_mutex_unlock(&mu)
aks_return aks_get_lock_state(keybag_handle_t h, keybag_state_t *s) { LOCK; struct bag *b = use(h); aks_return r = kAKSReturnBadArgument;
	if (b && s) { *s = (b->locked ? keybag_state_locked : keybag_state_unlocked) | (b->has_pass ? 0 : keybag_state_no_pin) | keybag_state_been_unlocked; r = 0; } UNLOCK; return r; }
aks_return aks_lock_bag(keybag_handle_t h) { LOCK; struct bag *b = use(h); aks_return r = kAKSReturnBadArgument;
	if (b) { uint8_t *sd; int sl; if (b->hk_ok && !bag_serialize(b, &sd, &sl)) { free(b->raw); b->rawlen = sl - 36; b->raw = malloc(b->rawlen); if (b->raw) memcpy(b->raw, sd + 8, b->rawlen); else b->rawlen = 0; free(sd); }	/* SIGN of what a later unlock checks */
		b->locked = 1; for (int c = 0; c < NCLASS; c++) memset(b->ck[c], 0, 32); memset(b->hk, 0, 32); b->hk_ok = 0; r = 0; } UNLOCK; return r; }
aks_return aks_unlock_bag(keybag_handle_t h, const void *pw, int l) { LOCK; struct bag *b = use(h); aks_return r = b ? try_unlock(b, pw, l) : kAKSReturnBadArgument; UNLOCK; return r; }
aks_return aks_create_bag(const void *pw, int l, keybag_type_t type, keybag_handle_t *h) { LOCK; aks_return r = kAKSReturnBadArgument;
	if (h) for (int i = 2; i <= MAXBAGS; i++) if (!bags[i].used) { r = make_bag(&bags[i], pw, l, type) ? kAKSReturnError : 0; if (!r) *h = i; break; } UNLOCK; return r; }
aks_return aks_save_bag(keybag_handle_t h, void **data, int *len) { LOCK; struct bag *b = use(h); aks_return r = kAKSReturnBadArgument;
	if (b && data && len) r = bag_serialize(b, (uint8_t **)data, len) ? kAKSReturnError : 0; UNLOCK; return r; }
aks_return aks_load_bag(const void *data, int len, keybag_handle_t *h) { LOCK; aks_return r = kAKSReturnDecodeError;
	if (h) for (int i = 2; i <= MAXBAGS; i++) if (!bags[i].used) { if (bag_parse(data, len, &bags[i]) == 0) { *h = i; r = 0; } break; } UNLOCK; return r; }
aks_return aks_unload_bag(keybag_handle_t h) { LOCK; aks_return r = kAKSReturnBadArgument; if (h > 1 && get(h)) { bag_free(&bags[h]); r = 0; } UNLOCK; return r; }
aks_return aks_invalidate_bag(const void *data, int len) { (void)data; (void)len; return 0; }
/* an unlocked bag may be reset without the old passcode, as the kernel service does (securityd: kb_reset) */
aks_return aks_change_secret(keybag_handle_t h, const void *op, int ol, const void *np, int nl, const void *a, int bb, const void *c) { (void)a; (void)bb; (void)c;
	LOCK; struct bag *b = use(h); aks_return r = kAKSReturnBadArgument;
	if (b && (r = (ol == 0 && !b->locked) ? 0 : try_unlock(b, op, ol)) == 0) { r = kAKSReturnError; b->has_pass = np && nl > 0; if (!rnd(b->salt, 20) && !seal_all(b, np, nl)) { r = 0; b->gen++; if (h == 0) persist_system(); } } UNLOCK; return r; }
aks_return aks_get_bag_uuid(keybag_handle_t h, uuid_t u) { LOCK; struct bag *b = use(h); aks_return r = kAKSReturnBadArgument; if (b) { uuid_copy(u, b->uuid); r = 0; } UNLOCK; return r; }
aks_return aks_generation(keybag_handle_t h, generation_option_t o, uint32_t *g) { LOCK; struct bag *b = use(h); aks_return r = kAKSReturnBadArgument;
	if (b && g) { if (o == generation_current || o == generation_noop) { *g = b->gen; r = 0; } } UNLOCK; return r; }
aks_return aks_assert_hold(keybag_handle_t h, uint32_t t, uint64_t to) { (void)h; (void)t; (void)to; return 0; }
aks_return aks_assert_drop(keybag_handle_t h, uint32_t t) { (void)h; (void)t; return 0; }

/* wrap / unwrap a key with a class key.  Items are wrapped under classes 6..13; every class is open once the bag is unlocked. */
static int class_ok(struct bag *b, keyclass_t c) { return c >= 0 && c < NCLASS && b->cl[c].have && b->cl[c].ktyp == 0; }	/* class 2 is asymmetric: no AES key wrap */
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

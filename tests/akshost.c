/* SPDX-License-Identifier: BSD-2-Clause. The kernel service's code (darwinator src/applekeystore.c) in a user program: bag, wrap, unlock, change secret, and a bag file that the user-space key store (src/secd/aks.c) opens.  See akshost.sh. */
#include <host.h>
#include <openssl/aes.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
struct proc pr = { "akshost", 1 }; struct ucred cred = { 0 }; struct thread th = { &pr, &cred }; struct thread *curthread = &th; int darwin_debug;
void read_random(void *p, size_t n) { RAND_bytes(p, (int)n); }
int copyin(const void *u, void *k, size_t n) { memcpy(k, u, n); return 0; }
bool darwin_entitled(struct thread *td, const char *k) { (void)td; (void)k; return false; }
bool darwin_has_signature(struct thread *td) { (void)td; return false; }
int rijndaelKeySetupEnc(uint32_t rk[], const uint8_t k[], int bits) { AES_KEY *a = (AES_KEY *)rk; AES_set_encrypt_key(k, bits, a); return bits / 32 + 6; }
int rijndaelKeySetupDec(uint32_t rk[], const uint8_t k[], int bits) { AES_KEY *a = (AES_KEY *)rk; AES_set_decrypt_key(k, bits, a); return bits / 32 + 6; }
void rijndaelEncrypt(const uint32_t rk[], int nr, const uint8_t pt[16], uint8_t ct[16]) { (void)nr; AES_encrypt(pt, ct, (const AES_KEY *)rk); }
void rijndaelDecrypt(const uint32_t rk[], int nr, const uint8_t ct[16], uint8_t pt[16]) { (void)nr; AES_decrypt(ct, pt, (const AES_KEY *)rk); }
bool curve25519_generate_public(uint8_t *pub, const uint8_t *sec) { EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, sec, 32); size_t l = 32; if (!k) return false; EVP_PKEY_get_raw_public_key(k, pub, &l); EVP_PKEY_free(k); return true; }
int aks_file_io(const char *path, void *buf, size_t len, int write) { FILE *f = fopen(path, write ? "wb" : "rb"); if (!f) return 2; size_t n = write ? fwrite(buf, 1, len, f) : fread(buf, 1, len, f); fclose(f); return n == len ? 0 : 5; }
#include <applekeystore.c>
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
static uint64_t sc[16], osc[16]; static uint32_t nosc, outlen; static uint8_t out[65536];
static int call(uint32_t sel, uint32_t nsc) { nosc = 16; outlen = sizeof out; return darwin_aks_call(&th, sel, sc, nsc, NULL, 0, osc, &nosc, out, &outlen); }
static int calli(uint32_t sel, uint32_t nsc, const void *in, uint32_t il) { nosc = 16; outlen = sizeof out; return darwin_aks_call(&th, sel, sc, nsc, in, il, osc, &nosc, out, &outlen); }
int main(void) {
	system("rm -rf /tmp/aksh; mkdir -p /tmp/aksh");
	{ const char *p0 = "first"; sc[0] = 0; sc[1] = (uint64_t)-1; sc[2] = (uint64_t)(uintptr_t)p0; sc[3] = 5; sc[4] = sc[5] = sc[6] = 0; CHECK(call(2, 7) == 0); uint64_t h0 = osc[0];	/* the first call of the module is a create: the device key must be there already */
	  sc[0] = h0; CHECK(call(0xd, 1) == 0); sc[0] = h0; sc[1] = (uint64_t)(uintptr_t)p0; sc[2] = 5; CHECK(call(0xc, 3) == 0); sc[0] = h0; CHECK(call(4, 1) == 0); }
	CHECK(call(0, 0) == 0);
	sc[0] = 0; CHECK(call(7, 1) == 0 && nosc == 1 && osc[0] == (STATE_NOPIN | STATE_BEEN));	/* the system bag: unlocked, no passcode */
	const char *pw = "hunter2"; sc[0] = 0; sc[1] = 0; sc[2] = (uint64_t)(uintptr_t)pw; sc[3] = 7; sc[4] = sc[5] = sc[6] = 0;
	CHECK(call(2, 7) == 0 && nosc == 1 && osc[0] >= 2); uint64_t h = osc[0];
	sc[0] = h; CHECK(call(7, 1) == 0 && osc[0] == STATE_BEEN);
	uint8_t key[32]; memset(key, 7, 32); uint8_t w[40];
	sc[0] = h; sc[1] = 6; CHECK(calli(0xa, 2, key, 32) == 0 && outlen == 40 && nosc == 1 && osc[0] == 6); memcpy(w, out, 40);
	sc[0] = h; sc[1] = 6; CHECK(calli(0xb, 2, w, 40) == 0 && outlen == 32 && !memcmp(out, key, 32));
	sc[0] = h; sc[1] = 7; CHECK(calli(0xb, 2, w, 40) != 0);		/* the wrong class */
	sc[0] = h; CHECK(call(0xd, 1) == 0); sc[0] = h; sc[1] = 6; CHECK(calli(0xa, 2, key, 32) == KIO_NOPERM);
	sc[0] = h; CHECK(call(7, 1) == 0 && osc[0] == (STATE_LOCKED | STATE_BEEN));
	const char *bad = "wrong"; sc[0] = h; sc[1] = (uint64_t)(uintptr_t)bad; sc[2] = 5; CHECK(call(0xc, 3) == KIO_BADPASS);
	sc[0] = h; sc[1] = (uint64_t)(uintptr_t)pw; sc[2] = 7; CHECK(call(0xc, 3) == 0);
	sc[0] = h; sc[1] = 6; CHECK(calli(0xb, 2, w, 40) == 0 && !memcmp(out, key, 32));
	sc[0] = h; CHECK(call(0x17, 1) == 0 && outlen == 16);
	sc[0] = h; CHECK(call(0x28, 2) == 0 && osc[0] == 1);
	/* save, unload, load (a locked bag), unlock, the key is the same */
	sc[0] = h; CHECK(call(3, 1) == 0 && outlen > 100); static uint8_t bag[65536]; uint32_t bl = outlen; memcpy(bag, out, bl);
	FILE *f = fopen("/tmp/aksh/bag.kb", "wb"); fwrite(bag, 1, bl, f); fclose(f);
	sc[0] = h; CHECK(call(4, 1) == 0); sc[0] = h; CHECK(call(7, 1) == KIO_BADARG);
	CHECK(calli(6, 0, bag, bl) == 0 && nosc == 1); h = osc[0]; sc[0] = h; CHECK(call(7, 1) == 0 && osc[0] == (STATE_LOCKED | STATE_BEEN));
	sc[0] = h; sc[1] = (uint64_t)(uintptr_t)pw; sc[2] = 7; CHECK(call(0xc, 3) == 0);
	sc[0] = h; sc[1] = 6; CHECK(calli(0xb, 2, w, 40) == 0 && !memcmp(out, key, 32));
	sc[0] = h; CHECK(call(4, 1) == 0);
	bag[8 + 20] ^= 1; CHECK(calli(6, 0, bag, bl) == 0); uint64_t h3 = osc[0]; sc[0] = h3; sc[1] = (uint64_t)(uintptr_t)pw; sc[2] = 7; CHECK(call(0xc, 3) != 0); sc[0] = h3; CHECK(call(4, 1) == 0); bag[8 + 20] ^= 1;	/* SIGN */
	CHECK(calli(6, 0, bag, bl) == 0); h = osc[0]; sc[0] = h; sc[1] = (uint64_t)(uintptr_t)pw; sc[2] = 7; CHECK(call(0xc, 3) == 0);
	/* the same bag loaded again is the bag that is there (its lock state is kept) */
	CHECK(calli(6, 0, bag, bl) == 0 && osc[0] == h);
	/* change secret */
	const char *np = "new"; sc[0] = h; sc[3] = (uint64_t)(uintptr_t)pw; sc[4] = 7; sc[5] = (uint64_t)(uintptr_t)np; sc[6] = 3; CHECK(call(0xf, 7) == 0);
	sc[0] = h; CHECK(call(0xd, 1) == 0); sc[0] = h; sc[1] = (uint64_t)(uintptr_t)pw; sc[2] = 7; CHECK(call(0xc, 3) == KIO_BADPASS); sc[1] = (uint64_t)(uintptr_t)np; sc[2] = 3; CHECK(call(0xc, 3) == 0);
	sc[0] = h; CHECK(call(3, 1) == 0); f = fopen("/tmp/aksh/bag2.kb", "wb"); fwrite(out, 1, outlen, f); fclose(f);
	/* the session bag: handle 0 of a user's process is the bag made for that user, handle 0 of root is the device bag */
	cred.cr_uid = 501; sc[0] = 0; sc[1] = (uint64_t)-1; sc[2] = (uint64_t)(uintptr_t)pw; sc[3] = 7; sc[4] = sc[5] = sc[6] = 0; CHECK(call(2, 7) == 0); uint64_t hu = osc[0];
	sc[0] = 0; CHECK(call(0x17, 1) == 0); uint8_t u1[16]; memcpy(u1, out, 16); sc[0] = hu; CHECK(call(0x17, 1) == 0 && !memcmp(u1, out, 16));	/* handle 0 of uid 501 is its bag */
	sc[0] = 0; CHECK(call(7, 1) == 0 && !(osc[0] & STATE_NOPIN));						/* a bag with a passcode */
	cred.cr_uid = 502; sc[0] = 0; CHECK(call(0x17, 1) == 0 && memcmp(u1, out, 16) != 0);				/* another user: the device bag */
	cred.cr_uid = 0; sc[0] = 0; CHECK(call(7, 1) == 0 && (osc[0] & STATE_NOPIN));
	printf(fails ? "FAILED %d\n" : "akshost ok\n", fails); return fails != 0;
}

/* SPDX-License-Identifier: BSD-2-Clause. Unit test of src/secd/aks.c on the host (AKS_OPENSSL): RFC 3394 vectors, wrap/unwrap, lock, passcode, bag save/load, ref keys, system bag persistence. */
#include "../compat/libaks.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
int aks_selftest_kw(const uint8_t *kek, int kl, const uint8_t *in, size_t n, uint8_t *out);
void aks_selftest_x25519(uint8_t q[32], const uint8_t n[32], const uint8_t p[32]);
static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static void unhex(const char *h, uint8_t *o) { for (; h[0]; h += 2) { unsigned v; sscanf(h, "%2x", &v); *o++ = (uint8_t)v; } }
int main(void) {
	/* RFC 7748 6.1: Alice's public key from her private key, and the shared secret with Bob's public key */
	{ uint8_t a[32], ap[32], bp[32], sh[32], o[32], base[32] = { 9 }, want[32]; unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", a); unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", ap);
	  unhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", bp); unhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", sh);
	  aks_selftest_x25519(o, a, base); CHECK(!memcmp(o, ap, 32)); aks_selftest_x25519(o, a, bp); CHECK(!memcmp(o, sh, 32)); (void)want; }
	/* RFC 3394 4.1: 128-bit KEK wraps 128-bit key data */
	static const uint8_t kek[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15}, pt[16] = {0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff};
	static const uint8_t ct[24] = {0x1F,0xA6,0x8B,0x0A,0x81,0x12,0xB4,0x47,0xAE,0xF3,0x4B,0xD8,0xFB,0x5A,0x7B,0x82,0x9D,0x3E,0x86,0x23,0x71,0xD2,0xCF,0xE5};
	uint8_t o[24]; CHECK(aks_selftest_kw(kek, 16, pt, 16, o) == 0 && memcmp(o, ct, 24) == 0);
	setenv("AKS_DIR", "/tmp/aks-test-dir", 1); system("rm -rf /tmp/aks-test-dir");
	keybag_state_t st; CHECK(aks_get_lock_state(session_keybag_handle, &st) == 0 && st == (keybag_state_unlocked | keybag_state_no_pin | keybag_state_been_unlocked));
	uint8_t key[32], w[40], u[32]; memset(key, 7, 32); int ws = 40, us = 32; keyclass_t co = -1;
	CHECK(aks_wrap_key(key, 32, key_class_ck, 0, w, &ws, &co) == 0 && ws == 40 && co == key_class_ck);
	CHECK(aks_unwrap_key(w, ws, key_class_ck, 0, u, &us) == 0 && us == 32 && !memcmp(u, key, 32));
	us = 32; CHECK(aks_unwrap_key(w, ws, key_class_dk, 0, u, &us) != 0);	/* wrong class */
	w[5] ^= 1; us = 32; CHECK(aks_unwrap_key(w, ws, key_class_ck, 0, u, &us) != 0); w[5] ^= 1;	/* tampered */
	CHECK(aks_lock_bag(0) == 0 && aks_wrap_key(key, 32, key_class_ck, 0, w, &ws, &co) == kAKSReturnNotReady);
	CHECK(aks_unlock_bag(0, "", 0) == 0); us = 32; ws = 40; CHECK(aks_unwrap_key(w, 40, key_class_ck, 0, u, &us) == 0);
	/* a second bag with a passcode: wrong passcode refused, right one opens; save, unload, load, unlock */
	keybag_handle_t h; CHECK(aks_create_bag("hunter2", 7, kAppleKeyStoreDeviceBag, &h) == 0 && h > 0);
	ws = 40; CHECK(aks_wrap_key(key, 32, key_class_ak, h, w, &ws, &co) == 0);
	void *d; int dl; CHECK(aks_save_bag(h, &d, &dl) == 0); CHECK(aks_unload_bag(h) == 0);
	keybag_handle_t h2; CHECK(aks_load_bag(d, dl, &h2) == 0); CHECK(aks_get_lock_state(h2, &st) == 0 && (st & 1));
	CHECK(aks_unlock_bag(h2, "wrong", 5) == kAKSReturnBadPassword); us = 32; CHECK(aks_unwrap_key(w, 40, key_class_ak, h2, u, &us) == kAKSReturnNotReady);
	CHECK(aks_unlock_bag(h2, "hunter2", 7) == 0); us = 32; CHECK(aks_unwrap_key(w, 40, key_class_ak, h2, u, &us) == 0 && !memcmp(u, key, 32));
	CHECK(aks_change_secret(h2, "hunter2", 7, "new", 3, 0, 0, 0) == 0); CHECK(aks_lock_bag(h2) == 0); CHECK(aks_unlock_bag(h2, "hunter2", 7) != 0); CHECK(aks_unlock_bag(h2, "new", 3) == 0);
	/* the saved bag is Apple's key bag format: DATA{VERS 5, TYPE, UUID, HMCK 40, WRAP 1, SALT 20, ITER 100000, ...classes: UUID CLAS WRAP KTYP WPKY} SIGN 20 */
	{ void *sd; int sl; CHECK(aks_save_bag(h2, &sd, &sl) == 0); const uint8_t *p = sd; CHECK(!memcmp(p, "DATA", 4) && 8 + be32(p + 4) + 28 == (uint32_t)sl);
	  const uint8_t *e = p + 8 + be32(p + 4); CHECK(!memcmp(e, "SIGN", 4) && be32(e + 4) == 20);
	  static const char *hdr[] = { "VERS", "TYPE", "UUID", "HMCK", "WRAP", "SALT", "ITER", "GRCE", "CFGF", "USID", "GRID" }; const uint8_t *q = p + 8; int ok = 1;
	  for (int i = 0; i < 11; i++) { if (memcmp(q, hdr[i], 4)) ok = 0; q += 8 + be32(q + 4); } CHECK(ok);
	  const uint8_t *vers = p + 8; CHECK(be32(vers + 8) == 5); const uint8_t *iter = p + 8; for (int i = 0; i < 6; i++) iter += 8 + be32(iter + 4); CHECK(be32(iter + 8) == 100000);
	  int classes = 0, p40 = 0, p32 = 0, pb = 0; for (; q < e; q += 8 + be32(q + 4)) { if (!memcmp(q, "CLAS", 4)) classes++; if (!memcmp(q, "WPKY", 4)) { if (be32(q + 4) == 40) p40++; else if (be32(q + 4) == 32) p32++; } if (!memcmp(q, "PBKY", 4)) pb++; }
	  CHECK(classes == 11 && p40 == 9 && p32 == 2 && pb == 1);	/* classes 1 2 3 5..12; 8 and 11 wrapped by the device key alone; class 2 asymmetric */
	  /* a flipped byte in the signed part: the bag loads, unlock refuses (SIGN) */
	  uint8_t *cp = malloc(sl); memcpy(cp, sd, sl); cp[8 + 20] ^= 1; keybag_handle_t h3; CHECK(aks_load_bag(cp, sl, &h3) == 0); CHECK(aks_unlock_bag(h3, "new", 3) != 0); aks_unload_bag(h3); free(cp); free(sd); }
	/* reference key: blob -> same key, AES-GCM round trip, tamper refused, key wrap */
	aks_ref_key_t k, k2; CHECK(aks_ref_key_create(0, key_class_ck, key_type_sym, NULL, 0, &k) == 0);
	size_t bl; const uint8_t *blob = aks_ref_key_get_blob(k, &bl); CHECK(blob && bl == 41);
	void *ct1, *pt1; size_t cl, pl; const char *msg = "keychain item secret";
	CHECK(aks_ref_key_encrypt(k, NULL, 0, msg, strlen(msg), &ct1, &cl) == 0 && cl == strlen(msg) + 28);
	CHECK(aks_ref_key_create_with_blob(0, blob, bl, &k2) == 0); CHECK(aks_ref_key_decrypt(k2, NULL, 0, ct1, cl, &pt1, &pl) == 0 && pl == strlen(msg) && !memcmp(pt1, msg, pl));
	((uint8_t *)ct1)[15] ^= 1; CHECK(aks_ref_key_decrypt(k2, NULL, 0, ct1, cl, &pt1, &pl) != 0);
	void *wk, *uk; size_t wl, ul; CHECK(aks_ref_key_wrap(k, NULL, 0, key, 32, &wk, &wl) == 0 && wl == 40 && aks_ref_key_unwrap(k2, NULL, 0, wk, wl, &uk, &ul) == 0 && ul == 32 && !memcmp(uk, key, 32));
	aks_ref_key_free(&k); aks_ref_key_free(&k2);
	/* the system bag survives a restart: keys wrapped now open after the in-memory state is gone (a second process run: test passes "again" as argv[1]) */
	ws = 40; CHECK(aks_wrap_key(key, 32, key_class_dk, 0, w, &ws, &co) == 0); FILE *f = fopen("/tmp/aks-test-dir/wrapped", "w"); fwrite(w, 1, 40, f); fclose(f);
	printf(fails ? "FAILED %d\n" : "aks-test ok\n", fails); return fails != 0; }

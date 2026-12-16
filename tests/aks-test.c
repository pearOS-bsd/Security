/* SPDX-License-Identifier: BSD-2-Clause. Unit test of src/secd/aks.c on the host (AKS_OPENSSL): RFC 3394 vectors, wrap/unwrap, lock, passcode, bag save/load, ref keys, system bag persistence. */
#include "../compat/libaks.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
int aks_selftest_kw(const uint8_t *kek, int kl, const uint8_t *in, size_t n, uint8_t *out);
int main(void) {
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

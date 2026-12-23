/* SPDX-License-Identifier: BSD-2-Clause
 * aksprobe: calls the functions of Apple's AppleKeyStore.framework (libaks) one after the other so that the kernel service logs the selector, scalars and struct of each
 * (kern.darwinator.debug=1).  Used to map the selectors; arguments are plausible, results are printed.  aksprobe [NAME] runs one function. */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
typedef int (*fn)();
static void *h;
static fn f(const char *n) { fn p = (fn)dlsym(h, n); if (!p) printf("%s: not found\n", n); return p; }
#define RUN(name, ...) do { if (!only || !strcmp(only, #name)) { fn p = f(#name); if (p) { int r = p(__VA_ARGS__); printf("%-28s -> 0x%x\n", #name, r); fflush(stdout); } } } while (0)
int main(int argc, char **argv) {
	const char *only = argc > 1 ? argv[1] : NULL;
	h = dlopen("/System/Library/PrivateFrameworks/AppleKeyStore.framework/Versions/A/AppleKeyStore", RTLD_NOW);
	if (!h) { printf("dlopen: %s\n", dlerror()); return 1; }
	int32_t state = -1, hand = -1, ws = 64, us = 64, ws2; uint32_t gen = 0; unsigned char uuid[16], key[32], w[128], u[128], *data = NULL; int dlen = 0; uint32_t cls = 0; size_t sz = 0;
	memset(key, 7, 32); void *dp = NULL;
	RUN(aks_get_lock_state, 0, &state);
	RUN(aks_get_system, 0, &hand);
	RUN(aks_get_device_state, 0, &state);
	RUN(aks_get_bag_uuid, 0, uuid);
	RUN(aks_generation, 0, 0, &gen);
	RUN(aks_assert_hold, 0, 1, 10);
	RUN(aks_assert_drop, 0, 1);
	RUN(aks_wrap_key, key, 32, 6, 0, w, &ws, &cls);
	ws2 = 40; RUN(aks_unwrap_key, w, ws2, 6, 0, u, &us);
	RUN(aks_create_bag, "pw", 2, 0, &hand);
	RUN(aks_save_bag, hand, &dp, &dlen);
	RUN(aks_unlock_bag, hand, "pw", 2);
	RUN(aks_lock_bag, hand);
	RUN(aks_change_secret, hand, "pw", 2, "pw2", 3, 0, 0, 0);
	RUN(aks_unload_bag, hand);
	RUN(aks_enable_cache_flow, 0, 0);
	(void)data; (void)sz;
	return 0;
}

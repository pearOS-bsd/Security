// SPDX-License-Identifier: BSD-2-Clause
// AppleKeyStore.framework (libaks), the calls Security.framework makes: IOConnectCallMethod on the AppleKeyStore service, with the selectors and
// scalars of the Mac (docs development/APPLEKEYSTORE.md; the service is darwinator's, src/applekeystore.c).
#include "iokit.h"
#include <mach/mach.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define EXPORT __attribute__((visibility("default")))
static io_connect_t aks;
static pthread_once_t once = PTHREAD_ONCE_INIT;
static void open_aks(void) {
	io_service_t s = IOServiceGetMatchingService(0, IOServiceMatching("AppleKeyStore"));
	if (s && IOServiceOpen(s, mach_task_self(), 0, &aks) == KERN_SUCCESS) IOConnectCallMethod(aks, 0, NULL, 0, NULL, 0, NULL, NULL, NULL, NULL);
	if (s) IOObjectRelease(s);
}
static kern_return_t call(uint32_t sel, const uint64_t *sc, uint32_t nsc, uint64_t *osc, uint32_t nosc, void *out, size_t *outlen) {
	pthread_once(&once, open_aks);
	if (!aks) return (kern_return_t)0xe00002c0;	// kIOReturnNoDevice
	return IOConnectCallMethod(aks, sel, sc, nsc, NULL, 0, osc, osc ? &nosc : NULL, out, outlen);
}

EXPORT kern_return_t aks_create_bag(const void *pw, int len, int type, int32_t *handle) {
	uint64_t sc[7] = { (uint64_t)type, (uint64_t)-1, (uint64_t)(uintptr_t)pw, (uint64_t)len, 0, 0, 0 }, o = 0;
	kern_return_t r = call(2, sc, 7, &o, 1, NULL, NULL);
	if (!r && handle) *handle = (int32_t)o;
	return r;
}
EXPORT kern_return_t aks_save_bag(int32_t h, void **data, int *len) {
	uint64_t sc = (uint64_t)(int64_t)h;
	size_t n = 0x8000;
	void *b = data && len ? malloc(n) : NULL;
	if (!b) return (kern_return_t)0xe00002c2;	// kIOReturnBadArgument
	kern_return_t r = call(3, &sc, 1, NULL, 0, b, &n);
	if (r) free(b);
	else { *data = b; *len = (int)n; }
	return r;
}
EXPORT kern_return_t aks_unload_bag(int32_t h) {
	uint64_t sc = (uint64_t)(int64_t)h;
	return call(4, &sc, 1, NULL, 0, NULL, NULL);
}
EXPORT kern_return_t aks_get_lock_state(int32_t h, uint32_t *state) {
	uint64_t sc = (uint64_t)(int64_t)h, o = 0;
	if (!state) return (kern_return_t)0xe00002c2;
	kern_return_t r = call(7, &sc, 1, &o, 1, NULL, NULL);
	if (!r) *state = (uint32_t)o;
	return r;
}
EXPORT kern_return_t aks_assert_hold(int32_t h, uint32_t type, uint64_t timeout) {
	uint64_t sc[3] = { (uint64_t)(int64_t)h, type, timeout };
	return call(0x1a, sc, 3, NULL, 0, NULL, NULL);
}
EXPORT kern_return_t aks_assert_drop(int32_t h, uint32_t type) {
	uint64_t sc[2] = { (uint64_t)(int64_t)h, type };
	return call(0x1b, sc, 2, NULL, 0, NULL, NULL);
}

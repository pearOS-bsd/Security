/* SPDX-License-Identifier: BSD-2-Clause. Second process: opens what the first one wrapped with the system bag (persistence). */
#include "../compat/libaks.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
int main(void) { uint8_t w[40], u[32], key[32]; memset(key, 7, 32); setenv("AKS_DIR", "/tmp/aks-test-dir", 1);
	FILE *f = fopen("/tmp/aks-test-dir/wrapped", "r"); if (!f || fread(w, 1, 40, f) != 40) { puts("FAIL no wrapped"); return 1; } fclose(f);
	int us = 32; int r = aks_unwrap_key(w, 40, key_class_dk, 0, u, &us); if (r || memcmp(u, key, 32)) { printf("FAIL persistence r=%x\n", r); return 1; } puts("aks-test persistence ok"); return 0; }

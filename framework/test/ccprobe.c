/* The layout of libcorecrypto's EC key context, which framework/compat/corecrypto/ccec.h declares: generate a key into a marked buffer and see where
 * the point and the scalar are, against what corecrypto's own export function writes. */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stddef.h>
extern const void *ccec_cp_256(void), *ccec_cp_384(void), *ccec_cp_521(void);
extern void *ccrng(int *error);
extern int ccec_generate_key_fips(const void *cp, void *rng, void *key);
extern size_t ccec_export_pub_size_cp(const void *cp);
extern int ccec_export_pub(void *key, void *out);
int main(void) {
	const void *(*cps[])(void) = { ccec_cp_256, ccec_cp_384, ccec_cp_521 };
	for (int i = 0; i < 3; i++) {
		const uint64_t *cp = cps[i]();
		size_t n = cp[0];
		static uint64_t key[80];
		memset(key, 0xa5, sizeof(key));
		int err = 0, r = ccec_generate_key_fips(cp, ccrng(&err), key);
		size_t last = 0;
		for (size_t j = 0; j < 80; j++) if (key[j] != 0xa5a5a5a5a5a5a5a5ULL) last = j;
		unsigned char pub[160];
		memset(pub, 0, sizeof(pub));
		ccec_export_pub(key, pub);
		/* X9.63: 04 || X (big endian) || Y */
		size_t len = (cp[1] + 7) / 8;
		uint64_t x0 = 0, y0 = 0;
		for (int b = 0; b < 8; b++) { x0 |= (uint64_t)pub[len - b] << (8 * b); y0 |= (uint64_t)pub[2 * len - b] << (8 * b); }
		printf("n %zu bitlen %llu result %d cp first %d, x at unit 2: %d, y at unit 2+n: %d, z at 2+2n is one: %d, last unit written %zu (4n+1 = %zu)\n",
		    n, (unsigned long long)cp[1], r, key[0] == (uintptr_t)cp, key[2] == x0, key[2 + n] == y0, key[2 + 2 * n] == 1, last, 4 * n + 1);
	}
	return 0;
}

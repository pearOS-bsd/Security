/* Which ccecies option word the Mac's SecCopyEncryptedToServerKey uses: decrypt a blob it made (dhenc enc DIR) with each value.  The blob is
 * taken apart by hand: the ephemeral key is the 65 bytes that start with 04, then the ciphertext (29 bytes here) and the 16 byte tag.
 *   eciesprobe DIR
 * BSD-2-Clause. */
#include <corecrypto/ccecies.h>
#include <corecrypto/ccaes.h>
#include <corecrypto/ccsha2.h>
#include <stdio.h>
#include <string.h>

ccec_const_cp_t ccec_cp_256(void);
int ccec_x963_import_priv(ccec_const_cp_t cp, size_t in_len, const uint8_t *in, ccec_full_ctx_t key);

static size_t readf(const char *dir, const char *name, uint8_t *buf, size_t max)
{
	char path[512]; snprintf(path, sizeof(path), "%s/%s", dir, name);
	FILE *f = fopen(path, "rb"); if (!f) return 0; size_t n = fread(buf, 1, max, f); fclose(f); return n;
}

int main(int argc, char **argv)
{
	uint8_t kb[256], blob[512], in[256], out[256], store[1024] __attribute__((aligned(16)));
	size_t kn = readf(argc > 1 ? argv[1] : ".", "key", kb, sizeof(kb)), bn = readf(argc > 1 ? argv[1] : ".", "blob", blob, sizeof(blob));
	ccec_full_ctx_t key = (ccec_full_ctx_t)store;
	if (!kn || !bn || ccec_x963_import_priv(ccec_cp_256(), kn, kb, key)) return 2;
	size_t at = 0; while (at + 65 < bn && !(blob[at] == 0x04 && blob[at - 1] == 65)) at++;
	/* after the key: OCTET STRING ciphertext, OCTET STRING tag */
	size_t p = at + 65, clen = blob[p + 1]; const uint8_t *ct = blob + p + 2, *tag = ct + clen + 2;
	memcpy(in, blob + at, 65); memcpy(in + 65, ct, clen); memcpy(in + 65 + clen, tag, 16);
	printf("blob %zu key at %zu ciphertext %zu\n", bn, at, clen);
	for (unsigned opt = 0; opt < 256; opt++) {
		struct ccecies_gcm e; size_t olen = sizeof(out);
		memset(&e, 0, sizeof(e));
		if (ccecies_decrypt_gcm_setup(&e, ccsha256_di(), ccaes_gcm_decrypt_mode(), 16, 16, opt)) continue;
		if (!ccecies_decrypt_gcm(key, &e, 65 + clen + 16, in, 0, NULL, 0, NULL, &olen, out))
			printf("options %u decrypt: %.*s\n", opt, (int)olen, out);
	}
	return 0;
}

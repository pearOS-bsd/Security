/* SecDH and the server encryption, between two programs: one with the Mac's Security.framework, one with ours (run it under DYLD_FRAMEWORK_PATH).
 *   dhenc dh DIR me peer      a key pair each, the public keys through DIR; both print the SHA-256 of the shared secret
 *   dhenc enc DIR             a P-256 key and a blob from SecCopyEncryptedToServerKey into DIR
 *   dhenc dec DIR             SecCopyDecryptedForServer of that blob
 * BSD-2-Clause. */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <CommonCrypto/CommonDigest.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

typedef struct OpaqueSecDHContext *SecDHContext;
OSStatus SecDHCreateFromParameters(const uint8_t *params, size_t params_len, SecDHContext *dh);
OSStatus SecDHCreate(uint32_t g, const uint8_t *p, size_t p_len, uint32_t l, const uint8_t *recip, size_t recip_len, SecDHContext *dh);
OSStatus SecDHGenerateKeypair(SecDHContext dh, uint8_t *pub, size_t *len);
OSStatus SecDHComputeKey(SecDHContext dh, const uint8_t *pub, size_t pub_len, uint8_t *key, size_t *key_len);
size_t SecDHGetMaxKeyLength(SecDHContext dh);
void SecDHDestroy(SecDHContext dh);
CFDataRef SecCopyEncryptedToServerKey(SecKeyRef key, CFDataRef data, CFErrorRef *error);
CFDataRef SecCopyDecryptedForServer(SecKeyRef key, CFDataRef blob, CFErrorRef *error);

/* RFC 3526 group 14 (2048 bit), generator 2 */
static const char P[] = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF";

static size_t readf(const char *dir, const char *name, uint8_t *buf, size_t max)
{
	char path[512]; snprintf(path, sizeof(path), "%s/%s", dir, name);
	for (int i = 0; i < 600; i++) { FILE *f = fopen(path, "rb"); if (f) { size_t n = fread(buf, 1, max, f); fclose(f); return n; } usleep(100000); }
	return 0;
}
static void writef(const char *dir, const char *name, const void *buf, size_t n)
{
	char path[512], tmp[520]; snprintf(path, sizeof(path), "%s/%s", dir, name); snprintf(tmp, sizeof(tmp), "%s.tmp", path);
	FILE *f = fopen(tmp, "wb"); if (!f) return; fwrite(buf, 1, n, f); fclose(f); rename(tmp, path);
}

static int dh(const char *dir, const char *me, const char *peer)
{
	uint8_t p[256], mine[300], theirs[300], key[300], md[32]; size_t mlen = sizeof(mine), klen = sizeof(key);
	for (int i = 0; i < 256; i++) sscanf(P + 2 * i, "%2hhx", &p[i]);
	SecDHContext c = NULL;
	OSStatus s = SecDHCreate(2, p, sizeof(p), 0, NULL, 0, &c);
	printf("create %d max %zu\n", (int)s, c ? SecDHGetMaxKeyLength(c) : 0);
	if (s) return 1;
	/* the same group as PKCS#3 parameters */
	uint8_t der[280] = { 0x30, 0x82, 0x01, 0x08, 0x02, 0x82, 0x01, 0x01, 0x00 }; memcpy(der + 9, p, 256); der[265] = 0x02; der[266] = 0x01; der[267] = 0x02;
	SecDHContext c2 = NULL; s = SecDHCreateFromParameters(der, 268, &c2);
	printf("parameters %d max %zu\n", (int)s, c2 ? SecDHGetMaxKeyLength(c2) : 0);
	s = SecDHGenerateKeypair(c, mine, &mlen);
	printf("keypair %d\n", (int)s);
	if (s) return 1;
	writef(dir, me, mine, mlen);
	size_t tlen = readf(dir, peer, theirs, sizeof(theirs));
	s = SecDHComputeKey(c, theirs, tlen, key, &klen);
	CC_SHA256(key, (CC_LONG)klen, md);
	printf("compute %d len %zu secret ", (int)s, s ? 0 : klen);
	for (int i = 0; i < 8; i++) printf("%02x", md[i]);
	printf("\n");
	SecDHDestroy(c); if (c2) SecDHDestroy(c2);
	return s != 0;
}

/* the server functions take the keys of the iOS flavour (SecECDoWith*Key), not the ones SecKeyCreateRandomKey gives on macOS */
SecKeyRef SecKeyCreateECPublicKey(CFAllocatorRef allocator, const uint8_t *key, CFIndex len, uint32_t encoding);
SecKeyRef SecKeyCreateECPrivateKey(CFAllocatorRef allocator, const uint8_t *key, CFIndex len, uint32_t encoding);
#define ENCODING_BYTES 7	/* kSecKeyEncodingBytes */

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc > 4 && !strcmp(argv[1], "dh")) return dh(argv[2], argv[3], argv[4]);
	if (argc < 3) return 2;
	const char *dir = argv[2], *msg = "pearOS server encryption test";
	CFErrorRef err = NULL; uint8_t buf[1024];
	if (!strcmp(argv[1], "enc")) {
		int bits = 256; CFNumberRef n = CFNumberCreate(NULL, kCFNumberIntType, &bits);
		const void *k[] = { kSecAttrKeyType, kSecAttrKeySizeInBits }, *v[] = { kSecAttrKeyTypeECSECPrimeRandom, n };
		SecKeyRef priv = SecKeyCreateRandomKey(CFDictionaryCreate(NULL, k, v, 2, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks), &err);
		if (!priv) { printf("no key\n"); return 1; }
		CFDataRef ex = SecKeyCopyExternalRepresentation(priv, NULL);
		CFDataRef plain = CFDataCreate(NULL, (const UInt8 *)msg, (CFIndex)strlen(msg));
		CFDataRef blob = SecCopyEncryptedToServerKey(SecKeyCreateECPublicKey(NULL, CFDataGetBytePtr(ex), 1 + 2 * 32, ENCODING_BYTES), plain, &err);
		printf("encrypt %s len %ld\n", blob ? "ok" : "FAILED", blob ? (long)CFDataGetLength(blob) : 0);
		if (!blob) { CFShow(err); return 1; }
		writef(dir, "key", CFDataGetBytePtr(ex), (size_t)CFDataGetLength(ex));
		writef(dir, "blob", CFDataGetBytePtr(blob), (size_t)CFDataGetLength(blob));
		return 0;
	}
	size_t kn = readf(dir, "key", buf, sizeof(buf));
	SecKeyRef priv = SecKeyCreateECPrivateKey(NULL, buf, (CFIndex)kn, ENCODING_BYTES);
	uint8_t blob[1024]; size_t bn = readf(dir, "blob", blob, sizeof(blob));
	CFDataRef out = priv ? SecCopyDecryptedForServer(priv, CFDataCreate(NULL, blob, (CFIndex)bn), &err) : NULL;
	printf("decrypt %s %.*s\n", out ? "ok" : "FAILED", out ? (int)CFDataGetLength(out) : 0, out ? (const char *)CFDataGetBytePtr(out) : "");
	if (!out && err) CFShow(err);
	return !out;
}

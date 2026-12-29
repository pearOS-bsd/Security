/* corecrypto's ECIES with AES-GCM, as SecServerEncryptionSupport.c calls it (libcorecrypto.dylib of the shared cache; its header is not open).
 * Declarations of ours.  The setup structure is filled and read by the library only: it is given more room than it needs.  The option values
 * (19 together) are what framework/test/eciesprobe.c finds in a blob of the Mac's framework; checked with framework/test/dhenc.c (each side decrypts what the other made). */
#pragma once
#include <corecrypto/cc.h>
#include <corecrypto/ccmode.h>
#include <corecrypto/ccdigest.h>
#include <corecrypto/ccec.h>
#include <corecrypto/ccrng.h>
#include <stddef.h>
#include <stdint.h>
__BEGIN_DECLS
struct ccecies_gcm { uint64_t opaque[32]; };
typedef struct ccecies_gcm *ccecies_gcm_t;

struct ccrng_state *ccrng(int *error);
#define ccrng_seckey()			ccrng(NULL)
/* 04 || x || y, and k after them for a private key */
static inline size_t ccec_x963_export_size(int full, ccec_pub_ctx_t key)
{
	return ((ccec_ctx_bitlen(key) + 7) / 8) * (size_t)(2 + !!full) + 1;
}

#define ECIES_EXPORT_PUB_STANDARD	1
#define ECIES_EPH_PUBKEY_IN_SHAREDINFO1	2
#define ECIES_LEGACY_IV			16

int ccecies_encrypt_gcm_setup(ccecies_gcm_t ecies, const struct ccdigest_info *di, struct ccrng_state *rng, const struct ccmode_gcm *aes_gcm_enc, uint32_t cipher_key_size, uint32_t mac_tag_size, uint32_t options);
int ccecies_decrypt_gcm_setup(ccecies_gcm_t ecies, const struct ccdigest_info *di, const struct ccmode_gcm *aes_gcm_dec, uint32_t cipher_key_size, uint32_t mac_tag_size, uint32_t options);
size_t ccecies_encrypt_gcm_ciphertext_size(ccec_pub_ctx_t public_key, ccecies_gcm_t ecies, size_t plaintext_len);
int ccecies_encrypt_gcm(ccec_pub_ctx_t public_key, const ccecies_gcm_t ecies, size_t plaintext_len, const uint8_t *plaintext, size_t sharedinfo1_byte_len, const void *sharedinfo_1, size_t sharedinfo2_byte_len, const void *sharedinfo_2, size_t *encrypted_blob_len, uint8_t *encrypted_blob);
size_t ccecies_decrypt_gcm_plaintext_size(ccec_full_ctx_t full_key, ccecies_gcm_t ecies, size_t ciphertext_len);
int ccecies_decrypt_gcm(ccec_full_ctx_t full_key, const ccecies_gcm_t ecies, size_t encrypted_blob_len, const uint8_t *encrypted_blob, size_t sharedinfo1_byte_len, const void *sharedinfo_1, size_t sharedinfo2_byte_len, const void *sharedinfo_2, size_t *plaintext_len, uint8_t *plaintext);
__END_DECLS

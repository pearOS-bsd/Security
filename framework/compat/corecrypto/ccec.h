/* corecrypto's elliptic curve interface, as Security.framework calls it (libcorecrypto.dylib of the shared cache; its header is not open).
 * Declarations of ours, from the calls in Apple's Security sources.  The key context layout is what the library writes: the curve pointer, then from
 * offset 16 the units x[n] y[n] z[n] (public) k[n] (private); checked by framework/test/ccprobe.c on P-256, P-384 and P-521. */
#pragma once
#include <corecrypto/cc.h>
#include <corecrypto/ccn.h>
#include <corecrypto/cczp.h>
#include <corecrypto/ccrng.h>
#include <corecrypto/ccdigest.h>
#include <corecrypto/ccasn1.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
__BEGIN_DECLS
typedef const struct cczp *ccec_const_cp_t;	/* the curve parameters start with the prime field (cczp) */
struct ccec_full_ctx { ccec_const_cp_t cp; __attribute__((aligned(16))) cc_unit ccn[]; } __attribute__((aligned(16)));
struct ccec_pub_ctx { ccec_const_cp_t cp; __attribute__((aligned(16))) cc_unit ccn[]; } __attribute__((aligned(16)));
typedef struct ccec_full_ctx *ccec_full_ctx_t;
typedef struct ccec_pub_ctx *ccec_pub_ctx_t;

#define ccec_pub_ctx_size(_size_)	(sizeof(struct ccec_pub_ctx) + 3 * ccn_sizeof_size(_size_))
#define ccec_full_ctx_size(_size_)	(sizeof(struct ccec_full_ctx) + 4 * ccn_sizeof_size(_size_))
#define ccec_full_ctx_decl(_size_, _name_)	cc_ctx_decl(struct ccec_full_ctx, ccec_full_ctx_size(_size_), _name_)
#define ccec_pub_ctx_decl(_size_, _name_)	cc_ctx_decl(struct ccec_pub_ctx, ccec_pub_ctx_size(_size_), _name_)
#define ccec_pub_ctx_decl_cp(_cp_, _name_)	ccec_pub_ctx_decl(ccec_ccn_size(_cp_), _name_)
#define ccec_full_ctx_decl_cp(_cp_, _name_)	ccec_full_ctx_decl(ccec_ccn_size(_cp_), _name_)
#define ccec_ctx_pub(_key_)		((ccec_pub_ctx_t)(_key_))
#define ccec_ctx_cp(_key_)		((_key_)->cp)
#define ccec_ctx_init(_cp_, _key_)	((_key_)->cp = (_cp_))
#define ccec_ctx_n(_key_)		(ccec_ctx_cp(_key_)->n)
#define ccec_ctx_x(_key_)		((_key_)->ccn)
#define ccec_ctx_y(_key_)		((_key_)->ccn + ccec_ctx_n(_key_))
#define ccec_ctx_k(_key_)		((_key_)->ccn + 3 * ccec_ctx_n(_key_))
#define ccec_ccn_size(_cp_)		ccn_sizeof_n((_cp_)->n)
#define ccec_cp_prime_size(_cp_)	(((_cp_)->bitlen + 7) / 8)
#define ccec_ctx_size(_key_)		((ccec_ctx_cp(_key_)->bitlen + 7) / 8)
#define ccec_export_pub_size(_key_)	(2 * ccec_ctx_size(_key_) + 1)

ccec_const_cp_t ccec_cp_192(void);
ccec_const_cp_t ccec_cp_224(void);
ccec_const_cp_t ccec_cp_256(void);
ccec_const_cp_t ccec_cp_384(void);
ccec_const_cp_t ccec_cp_521(void);
ccec_const_cp_t ccec_get_cp(size_t keysize);
ccec_const_cp_t ccec_curve_for_length_lookup(size_t keylen, ccec_const_cp_t (*cp0)(void), ...);
bool ccec_keysize_is_supported(size_t keysize);
size_t ccec_x963_import_pub_size(size_t in_len);
size_t ccec_x963_import_priv_size(size_t in_len);
/* an upper bound of the DER signature: SEQUENCE of two INTEGERs of the order's size plus a sign byte (inline in corecrypto, not exported) */
#define ccec_sign_max_size(_cp_)	(2 * (ccec_cp_prime_size(_cp_) + 3) + 3)
#define ccec_cp_n(_cp_)			((_cp_)->n)
int ccec_generate_key_fips(ccec_const_cp_t cp, struct ccrng_state *rng, ccec_full_ctx_t key);
int ccec_sign(ccec_full_ctx_t key, size_t digest_len, const uint8_t *digest, size_t *sig_len, uint8_t *sig, struct ccrng_state *rng);
int ccec_verify(ccec_pub_ctx_t key, size_t digest_len, const uint8_t *digest, size_t sig_len, const uint8_t *sig, bool *valid);
int ccec_export_pub(ccec_pub_ctx_t key, void *out);
int ccec_import_pub(ccec_const_cp_t cp, size_t in_len, const uint8_t *in, ccec_pub_ctx_t key);
int ccec_der_import_priv_keytype(size_t length, const uint8_t *data, ccoid_t *oid, size_t *n);
int ccec_der_import_priv(ccec_const_cp_t cp, size_t length, const uint8_t *data, ccec_full_ctx_t full_key);
int ccecdh_compute_shared_secret(ccec_full_ctx_t private_key, ccec_pub_ctx_t public_key, size_t *computed_shared_secret_len, uint8_t *computed_shared_secret, struct ccrng_state *masking_rng);
struct ccrfc6637_curve { char opaque[1]; };
struct ccrfc6637_wrap { char opaque[1]; };
size_t ccec_rfc6637_wrap_key_size(ccec_pub_ctx_t public_key, unsigned long flags, size_t key_len);
int ccec_rfc6637_wrap_key(ccec_pub_ctx_t public_key, void *wrapped_key, unsigned long flags, uint8_t symm_alg_id, size_t key_len, const void *key,
    const struct ccrfc6637_curve *curve, const struct ccrfc6637_wrap *wrap, const uint8_t *fingerprint, struct ccrng_state *rng);
int ccec_rfc6637_unwrap_key(ccec_full_ctx_t private_key, size_t *key_len, void *key, unsigned long flags, uint8_t *symm_alg_id,
    const struct ccrfc6637_curve *curve, const struct ccrfc6637_wrap *wrap, const uint8_t *fingerprint, size_t wrapped_key_len, const void *wrapped_key);
/* the DER object identifiers of the curves (SEC 2 / RFC 5480) */
#define CC_EC_OID_SECP192R1 {((unsigned char *)"\x06\x08\x2A\x86\x48\xCE\x3D\x03\x01\x01")}
#define CC_EC_OID_SECP256R1 {((unsigned char *)"\x06\x08\x2A\x86\x48\xCE\x3D\x03\x01\x07")}
#define CC_EC_OID_SECP224R1 {((unsigned char *)"\x06\x05\x2B\x81\x04\x00\x21")}
#define CC_EC_OID_SECP384R1 {((unsigned char *)"\x06\x05\x2B\x81\x04\x00\x22")}
#define CC_EC_OID_SECP521R1 {((unsigned char *)"\x06\x05\x2B\x81\x04\x00\x23")}
extern const struct ccrfc6637_curve ccec_rfc6637_dh_curve_p256, ccec_rfc6637_dh_curve_p521;
extern const struct ccrfc6637_wrap ccec_rfc6637_wrap_sha256_kek_aes128, ccec_rfc6637_wrap_sha512_kek_aes256;
extern const struct ccrfc6637_wrap ccec_rfc6637_unwrap_sha256_kek_aes128, ccec_rfc6637_unwrap_sha512_kek_aes256;
__END_DECLS
/* Inline in corecrypto's own headers (not exported by libcorecrypto). */
#define ccec_ctx_bitlen(key)			(ccec_ctx_cp(key)->bitlen)
#define ccec_compact_export_size(fullkey, key)	(ccec_ctx_size(key) * ((fullkey) ? 2 : 1))
#define ccec_full_ctx_clear_cp(cp, key)		cc_clear(ccec_full_ctx_size(ccec_ccn_size(cp)), key)
/* Exported by libcorecrypto; without a declaration a call would be compiled as returning int. */
#include <corecrypto/ccrng.h>
int ccec_compact_export(const int fullkey, void *out, ccec_full_ctx_t key);
int ccec_compact_generate_key(ccec_const_cp_t cp, struct ccrng_state *rng, ccec_full_ctx_t key);
int ccec_compact_import_pub(ccec_const_cp_t cp, size_t in_len, const uint8_t *in, ccec_pub_ctx_t key);
int ccec_compute_key(ccec_full_ctx_t private_key, ccec_pub_ctx_t public_key, size_t *computed_key_len, uint8_t *computed_key);
int ccec_generate_key_deterministic(ccec_const_cp_t cp, size_t entropy_len, const uint8_t *entropy, struct ccrng_state *rng, uint32_t flags, ccec_full_ctx_t key);

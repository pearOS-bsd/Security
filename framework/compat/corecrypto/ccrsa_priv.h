/* corecrypto's RSA calls that the public ccrsa.h lacks, as Security.framework makes them (declarations of ours, from the call sites). */
#pragma once
#include <corecrypto/ccrsa.h>
#include <corecrypto/ccrng.h>
#include <corecrypto/ccdigest.h>
__BEGIN_DECLS
int ccrsa_generate_fips186_key(size_t nbits, ccrsa_full_ctx_t fk, size_t e_nbytes, const void *e_bytes, struct ccrng_state *rng_mr, struct ccrng_state *rng);
int ccrsa_priv_crypt(ccrsa_full_ctx_t key, cc_unit *out, const cc_unit *in);
int ccrsa_eme_pkcs1v15_encode(struct ccrng_state *rng, size_t r_size, cc_unit *r, size_t s_size, const uint8_t *s);
int ccrsa_eme_pkcs1v15_decode(size_t *r_size, uint8_t *r, size_t s_size, cc_unit *s);
int ccrsa_eme_pkcs1v15_decode_safe(ccrsa_full_ctx_t key, size_t *r_size, uint8_t *r, size_t s_size, cc_unit *s);
int ccrsa_emsa_pkcs1v15_encode(size_t emlen, uint8_t *em, size_t dgstlen, const uint8_t *dgst, const uint8_t *oid);
int ccrsa_emsa_pkcs1v15_verify(size_t emlen, uint8_t *em, size_t dgstlen, const uint8_t *dgst, const uint8_t *oid);
int ccrsa_emsa_pss_encode(const struct ccdigest_info *di, const struct ccdigest_info *mgf_di, size_t salt_len, const uint8_t *salt,
    size_t mhash_len, const uint8_t *mhash, size_t modBits, uint8_t *em);
int ccrsa_emsa_pss_decode(const struct ccdigest_info *di, const struct ccdigest_info *mgf_di, size_t salt_len,
    size_t mhash_len, const uint8_t *mhash, size_t modBits, uint8_t *em);
int ccrsa_oaep_encode(const struct ccdigest_info *di, struct ccrng_state *rng, size_t r_size, cc_unit *r, size_t message_len, const uint8_t *message);
int ccrsa_oaep_decode(const struct ccdigest_info *di, size_t *r_len, uint8_t *r, size_t ctxt_len, cc_unit *ctext);
__END_DECLS

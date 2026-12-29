/* ML-DSA of libcorecrypto as SecMLDSAKey.m calls it (exported functions on macOS 26.7.2; a context begins with its parameters, as every corecrypto
 * context does).  BSD-2-Clause. */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <corecrypto/cc.h>
#include <corecrypto/ccrng.h>
struct ccmldsa_params;
struct ccmldsa_pub_ctx { const struct ccmldsa_params *params; };
struct ccmldsa_full_ctx { const struct ccmldsa_params *params; };
typedef struct ccmldsa_pub_ctx *ccmldsa_pub_ctx_t;
typedef struct ccmldsa_full_ctx *ccmldsa_full_ctx_t;
const struct ccmldsa_params *ccmldsa65(void);
const struct ccmldsa_params *ccmldsa87(void);
size_t ccmldsa_sizeof_full_ctx(const struct ccmldsa_params *p);
size_t ccmldsa_sizeof_pub_ctx(const struct ccmldsa_params *p);
void ccmldsa_full_ctx_init(ccmldsa_full_ctx_t ctx, const struct ccmldsa_params *p);
void ccmldsa_pub_ctx_init(ccmldsa_pub_ctx_t ctx, const struct ccmldsa_params *p);
ccmldsa_pub_ctx_t ccmldsa_public_ctx(ccmldsa_full_ctx_t ctx);
#define ccmldsa_full_ctx_clear(p, ctx) cc_clear(ccmldsa_sizeof_full_ctx(p), ctx)
#define ccmldsa_pub_ctx_clear(p, ctx) cc_clear(ccmldsa_sizeof_pub_ctx(p), ctx)
size_t ccmldsa_pubkey_nbytes_params(const struct ccmldsa_params *p);
size_t ccmldsa_privkey_nbytes_params(const struct ccmldsa_params *p);
size_t ccmldsa_signature_nbytes_params(const struct ccmldsa_params *p);
size_t ccmldsa_pubkey_nbytes_ctx(const ccmldsa_pub_ctx_t ctx);
size_t ccmldsa_privkey_nbytes_ctx(const ccmldsa_pub_ctx_t ctx);
size_t ccmldsa_signature_nbytes_ctx(const ccmldsa_pub_ctx_t ctx);
int ccmldsa_import_pubkey(const struct ccmldsa_params *p, size_t len, const uint8_t *bytes, ccmldsa_pub_ctx_t ctx);
int ccmldsa_import_privkey(const struct ccmldsa_params *p, size_t len, const uint8_t *bytes, ccmldsa_full_ctx_t ctx);
int ccmldsa_export_pubkey(const ccmldsa_pub_ctx_t ctx, size_t len, uint8_t *bytes);
int ccmldsa_export_privkey(const ccmldsa_full_ctx_t ctx, size_t len, uint8_t *bytes);
int ccmldsa_generate_key(ccmldsa_full_ctx_t ctx, struct ccrng_state *rng);
int ccmldsa_sign(const ccmldsa_full_ctx_t ctx, size_t sig_len, uint8_t *sig, size_t msg_len, const uint8_t *msg, struct ccrng_state *rng);
int ccmldsa_sign_with_context(const ccmldsa_full_ctx_t ctx, size_t sig_len, uint8_t *sig, size_t msg_len, const uint8_t *msg, size_t context_len, const uint8_t *context, struct ccrng_state *rng);
int ccmldsa_verify(const ccmldsa_pub_ctx_t ctx, size_t sig_len, const uint8_t *sig, size_t msg_len, const uint8_t *msg);

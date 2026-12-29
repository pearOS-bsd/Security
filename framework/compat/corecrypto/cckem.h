/* ML-KEM of libcorecrypto as SecMLKEMKey.m calls it: all of these are exported functions on macOS 26.7.2.  BSD-2-Clause. */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <corecrypto/cc.h>
#include <corecrypto/ccrng.h>
struct cckem_info;
struct cckem_full_ctx { const struct cckem_info *info; };
struct cckem_pub_ctx { const struct cckem_info *info; };
typedef struct cckem_full_ctx *cckem_full_ctx_t;
typedef struct cckem_pub_ctx *cckem_pub_ctx_t;
const struct cckem_info *cckem_mlkem768(void);
const struct cckem_info *cckem_mlkem1024(void);
const struct cckem_info *cckem_kyber768(void);
const struct cckem_info *cckem_kyber1024(void);
size_t cckem_sizeof_full_ctx(const struct cckem_info *info);
size_t cckem_sizeof_pub_ctx(const struct cckem_info *info);
void cckem_full_ctx_init(cckem_full_ctx_t ctx, const struct cckem_info *info);
void cckem_pub_ctx_init(cckem_pub_ctx_t ctx, const struct cckem_info *info);
cckem_pub_ctx_t cckem_public_ctx(cckem_full_ctx_t ctx);
size_t cckem_pubkey_nbytes_info(const struct cckem_info *info);
size_t cckem_privkey_nbytes_info(const struct cckem_info *info);
size_t cckem_pubkey_nbytes_ctx(const cckem_pub_ctx_t ctx);
size_t cckem_privkey_nbytes_ctx(const cckem_pub_ctx_t ctx);
size_t cckem_shared_key_nbytes_ctx(const cckem_pub_ctx_t ctx);
size_t cckem_encapsulated_key_nbytes_ctx(const cckem_pub_ctx_t ctx);
int cckem_import_pubkey(const struct cckem_info *info, size_t len, const uint8_t *bytes, cckem_pub_ctx_t ctx);
int cckem_import_privkey(const struct cckem_info *info, size_t len, const uint8_t *bytes, cckem_full_ctx_t ctx);
int cckem_export_pubkey(const cckem_pub_ctx_t ctx, size_t *len, uint8_t *bytes);
int cckem_export_privkey(const cckem_full_ctx_t ctx, size_t *len, uint8_t *bytes);
int cckem_generate_key(cckem_full_ctx_t ctx, struct ccrng_state *rng);
int cckem_encapsulate(const cckem_pub_ctx_t ctx, size_t ek_len, uint8_t *ek, size_t sk_len, uint8_t *sk, struct ccrng_state *rng);
int cckem_decapsulate(const cckem_full_ctx_t ctx, size_t ek_len, const uint8_t *ek, size_t sk_len, uint8_t *sk);
#define cckem_full_ctx_clear(info, ctx) cc_clear(cckem_sizeof_full_ctx(info), ctx)
#define cckem_pub_ctx_clear(info, ctx) cc_clear(cckem_sizeof_pub_ctx(info), ctx)
size_t cckem_shared_key_nbytes_info(const struct cckem_info *info);
size_t cckem_encapsulated_key_nbytes_info(const struct cckem_info *info);

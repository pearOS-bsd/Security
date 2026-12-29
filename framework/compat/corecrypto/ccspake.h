/* The SPAKE2+ calls of libcorecrypto that SecProtocolTypes.m makes (all exported by the Mac's libcorecrypto).  BSD-2-Clause. */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <corecrypto/cc.h>
#include <corecrypto/ccrng.h>
typedef const struct ccspake_cp *ccspake_const_cp_t;
ccspake_const_cp_t ccspake_cp_256_rfc(void);
size_t ccspake_sizeof_w(ccspake_const_cp_t cp);
size_t ccspake_sizeof_point(ccspake_const_cp_t cp);
int ccspake_reduce_w(ccspake_const_cp_t cp, size_t w_len, const uint8_t *w, size_t out_len, uint8_t *out);
int ccspake_reduce_w_RFC9383(ccspake_const_cp_t cp, size_t w_len, const uint8_t *w, size_t out_len, uint8_t *out);
int ccspake_generate_L(ccspake_const_cp_t cp, size_t w1_len, const uint8_t *w1, size_t L_len, uint8_t *L, struct ccrng_state *rng);

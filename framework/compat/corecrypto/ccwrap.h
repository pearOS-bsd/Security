/* corecrypto's AES key wrap, RFC 3394 (declarations of ours, from SecEMCS.m): the wrapped key is 8 bytes longer. */
#pragma once
#include <corecrypto/ccmode.h>
#define CCWRAP_SEMIBLOCK	8
#define ccwrap_wrapped_size(_n_)	((_n_) + 8)
#define ccwrap_unwrapped_size(_n_)	((_n_) - 8)
int ccwrap_auth_encrypt(const struct ccmode_ecb *mode, ccecb_ctx *ctx, size_t len, const void *plain, size_t *out_len, void *out);
int ccwrap_auth_decrypt(const struct ccmode_ecb *mode, ccecb_ctx *ctx, size_t len, const void *wrapped, size_t *out_len, void *out);

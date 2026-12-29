/* corecrypto's Diffie-Hellman, as SecDH.c calls it (libcorecrypto.dylib of the shared cache; its header is not open).  Declarations of ours.
 * The group and key layouts are not relied on: a group starts with its size in units (cczp.n), everything else is read and written by the
 * library, so the contexts are only given more room than it needs, and y is taken out with ccdh_export_pub. */
#pragma once
#include <corecrypto/cc.h>
#include <corecrypto/ccn.h>
#include <corecrypto/cczp.h>
#include <corecrypto/ccrng.h>
#include <stddef.h>
#include <stdint.h>
__BEGIN_DECLS
typedef struct cczp *ccdh_gp_t;
typedef struct ccdh_full_ctx *ccdh_full_ctx_t;
typedef struct ccdh_pub_ctx *ccdh_pub_ctx_t;

#define ccdh_gp_n(_gp_)			((_gp_)->n)
/* _size_ in bytes: the prime, its reciprocal, the generator, the order and a few words; 8 times that is more than enough */
#define ccdh_gp_size(_size_)		(8 * (size_t)(_size_) + 1024)
#define ccdh_full_ctx_size(_size_)	(4 * (size_t)(_size_) + 256)
#define ccdh_gp_prime_size(_gp_)	((size_t)ccdh_gp_n(_gp_) * sizeof(cc_unit))
#define ccdh_pub_ctx_decl_gp(_gp_, _name_) \
	uint64_t _name_##_store[4 * (size_t)ccdh_gp_n(_gp_) + 32]; ccdh_pub_ctx_t _name_ = (ccdh_pub_ctx_t)_name_##_store

#ifndef CC_MAX_ALIGNMENT
#define CC_MAX_ALIGNMENT		16
#endif
#ifndef cc_pad_align
#define cc_pad_align(_x_)		(((uintptr_t)(_x_) + CC_MAX_ALIGNMENT - 1) & ~(uintptr_t)(CC_MAX_ALIGNMENT - 1))
#endif
void ccdh_export_pub(ccdh_pub_ctx_t key, void *out);
/* y of a key as units, for SecDH.c (it has the group in the variable gp).  ccdh_export_pub writes as many bytes as the prime has; how many
 * is seen from two exports over different fillings. */
#define PEAR_CCDH_MAX_N		128	/* 8192 bits */
#define ccdh_ctx_y(_key_)		pear_ccdh_y(gp, (ccdh_pub_ctx_t)(_key_))
static inline cc_unit *pear_ccdh_y(ccdh_gp_t gp, ccdh_pub_ctx_t key)
{
	static _Thread_local cc_unit y[PEAR_CCDH_MAX_N];
	uint8_t a[sizeof(y)], b[sizeof(y)];
	size_t size = ccdh_gp_prime_size(gp), len = size;
	__builtin_memset(y, 0, sizeof(y));
	if (size > sizeof(y)) return y;
	__builtin_memset(a, 0x00, size); __builtin_memset(b, 0xff, size);
	ccdh_export_pub(key, a); ccdh_export_pub(key, b);
	while (len && a[len - 1] != b[len - 1]) len--;
	ccn_read_uint(ccdh_gp_n(gp), y, len, a);
	return y;
}

int ccdh_init_gp_from_bytes(ccdh_gp_t gp, cc_size n, size_t pSize, const uint8_t *p, size_t gSize, const uint8_t *g, size_t qSize, const uint8_t *q, size_t l);
int ccdh_generate_key(ccdh_gp_t gp, struct ccrng_state *rng, ccdh_full_ctx_t key);
int ccdh_import_pub(ccdh_gp_t gp, size_t in_len, const uint8_t *in, ccdh_pub_ctx_t key);
int ccdh_compute_shared_secret(ccdh_full_ctx_t private_key, ccdh_pub_ctx_t public_key, size_t *computed_shared_secret_len, uint8_t *computed_shared_secret, struct ccrng_state *rng);
__END_DECLS

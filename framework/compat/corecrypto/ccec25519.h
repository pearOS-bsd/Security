/* corecrypto's X25519 / Ed25519 (declarations of ours, from SecKeyCurve25519.m; key and signature lengths are those of RFC 7748 / RFC 8032). */
#pragma once
#include <corecrypto/ccdigest.h>
#include <corecrypto/ccrng.h>
typedef uint8_t ccec25519key[32];
typedef ccec25519key ccec25519secretkey, ccec25519pubkey, ccec25519base;
typedef uint8_t ccec25519signature[64];
__BEGIN_DECLS
int cccurve25519_make_pub_with_rng(struct ccrng_state *rng, ccec25519pubkey pk, const ccec25519secretkey sk);
int cccurve25519_make_key_pair(struct ccrng_state *rng, ccec25519pubkey pk, ccec25519secretkey sk);
int cccurve25519_with_rng(struct ccrng_state *rng, ccec25519key out, const ccec25519secretkey sk, const ccec25519base base);
int cced25519_make_pub_with_rng(const struct ccdigest_info *di, struct ccrng_state *rng, ccec25519pubkey pk, const ccec25519secretkey sk);
int cced25519_make_key_pair(const struct ccdigest_info *di, struct ccrng_state *rng, ccec25519pubkey pk, ccec25519secretkey sk);
int cced25519_sign_with_rng(const struct ccdigest_info *di, struct ccrng_state *rng, ccec25519signature sig, size_t len, const void *msg, const ccec25519pubkey pk, const ccec25519secretkey sk);
int cced25519_verify(const struct ccdigest_info *di, size_t len, const void *msg, const ccec25519signature sig, const ccec25519pubkey pk);
__END_DECLS

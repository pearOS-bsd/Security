/* corecrypto's X448 / Ed448 (declarations of ours, from SecKeyCurve448.m; lengths of RFC 7748 / RFC 8032). */
#pragma once
#include <corecrypto/ccrng.h>
typedef uint8_t cccurve448key[56];
typedef cccurve448key ccec448key, ccec448secretkey, ccec448pubkey, ccec448base;
typedef uint8_t cced448secretkey[57], cced448pubkey[57];
typedef uint8_t cced448signature[114];
__BEGIN_DECLS
int cccurve448_make_pub(struct ccrng_state *rng, cccurve448key pk, const cccurve448key sk);
int cccurve448_make_key_pair(struct ccrng_state *rng, cccurve448key pk, cccurve448key sk);
int cccurve448(struct ccrng_state *rng, cccurve448key out, const cccurve448key sk, const cccurve448key base);
int cced448_make_pub(struct ccrng_state *rng, cced448pubkey pk, const cced448secretkey sk);
int cced448_make_key_pair(struct ccrng_state *rng, cced448pubkey pk, cced448secretkey sk);
int cced448_sign(struct ccrng_state *rng, cced448signature sig, size_t len, const void *msg, const cced448pubkey pk, const cced448secretkey sk);
int cced448_verify(size_t len, const void *msg, const cced448signature sig, const cced448pubkey pk);
__END_DECLS

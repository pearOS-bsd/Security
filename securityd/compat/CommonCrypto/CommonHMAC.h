/* CommonCrypto's CommonHMAC.h (public API) as far as the legacy securityd uses it; the functions are in libcommonCrypto of the system.  SPDX-License-Identifier: BSD-2-Clause */
#pragma once
#include <stdint.h>
#include <CommonCrypto/CommonDigest.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
enum { kCCHmacAlgSHA1, kCCHmacAlgMD5, kCCHmacAlgSHA256, kCCHmacAlgSHA384, kCCHmacAlgSHA512, kCCHmacAlgSHA224 };
typedef uint32_t CCHmacAlgorithm;
typedef struct { uint32_t ctx[96]; } CCHmacContext;
void CCHmacInit(CCHmacContext *ctx, CCHmacAlgorithm algorithm, const void *key, size_t keyLength);
void CCHmacUpdate(CCHmacContext *ctx, const void *data, size_t dataLength);
void CCHmacFinal(CCHmacContext *ctx, void *macOut);
void CCHmac(CCHmacAlgorithm algorithm, const void *key, size_t keyLength, const void *data, size_t dataLength, void *macOut);
#ifdef __cplusplus
}
#endif

/* The part of CommonCrypto's CommonDigestSPI.h that the legacy securityd uses; the functions are in libcorecrypto/libcommonCrypto of the system.  SPDX-License-Identifier: BSD-2-Clause */
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <CommonCrypto/CommonDigest.h>
#ifndef CC_SHA256_DIGEST_LENGTH
#define CC_MD5_DIGEST_LENGTH 16
#define CC_SHA1_DIGEST_LENGTH 20
#define CC_SHA224_DIGEST_LENGTH 28
#define CC_SHA256_DIGEST_LENGTH 32
#define CC_SHA384_DIGEST_LENGTH 48
#define CC_SHA512_DIGEST_LENGTH 64
#endif
#ifdef __cplusplus
extern "C" {
#endif
typedef enum { kCCDigestNone = 0, kCCDigestMD2 = 1, kCCDigestMD4 = 2, kCCDigestMD5 = 3, kCCDigestRMD128 = 4, kCCDigestRMD160 = 5, kCCDigestRMD256 = 6, kCCDigestRMD320 = 7,
	kCCDigestSHA1 = 8, kCCDigestSHA224 = 9, kCCDigestSHA256 = 10, kCCDigestSHA384 = 11, kCCDigestSHA512 = 12 } CCDigestAlgorithm;
typedef CCDigestAlgorithm CCDigestAlg;
typedef struct CCDigestCtx *CCDigestRef;
int CCDigest(CCDigestAlgorithm algorithm, const uint8_t *data, size_t length, uint8_t *output);
CCDigestRef CCDigestCreate(CCDigestAlg alg);
int CCDigestUpdate(CCDigestRef ctx, const void *data, size_t length);
int CCDigestFinal(CCDigestRef ctx, uint8_t *digestOut);
void CCDigestDestroy(CCDigestRef ctx);
size_t CCDigestOutputSize(CCDigestRef ctx);
#ifdef __cplusplus
}
#endif

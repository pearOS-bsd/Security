#pragma once
#include <CommonCrypto/CommonDigest.h>
/* The one-shot digest of CommonDigestSPI.h (CommonCrypto, in the Mac's shared cache). */
typedef enum { kCCDigestNone = 0, kCCDigestMD2 = 1, kCCDigestMD4 = 2, kCCDigestMD5 = 3, kCCDigestRMD128 = 4, kCCDigestRMD160 = 5, kCCDigestRMD256 = 6, kCCDigestRMD320 = 7,
	kCCDigestSHA1 = 8, kCCDigestSHA224 = 9, kCCDigestSHA256 = 10, kCCDigestSHA384 = 11, kCCDigestSHA512 = 12 } CCDigestAlgorithm;
int CCDigest(CCDigestAlgorithm algorithm, const uint8_t *data, size_t length, uint8_t *output);

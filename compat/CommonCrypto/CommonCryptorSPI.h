#pragma once
#include <CommonCrypto/CommonCryptor.h>
/* the deprecated one-call GCM that SecDbKeychainItem.m (V6 items) still uses; it is in the Mac's libcommonCrypto */
CCCryptorStatus CCCryptorGCM(CCOperation op, CCAlgorithm alg, const void *key, size_t keyLength, const void *iv, size_t ivLen, const void *aData, size_t aDataLen,
	const void *dataIn, size_t dataInLength, void *dataOut, void *tag, size_t *tagLength);

/* <openssl/sha.h> for Security.framework's copy of OpenSSL 0.9.8: the context types, from CommonCrypto. */
#pragma once
#include <CommonCrypto/CommonDigest.h>
#define SHA_DIGEST_LENGTH	CC_SHA1_DIGEST_LENGTH
typedef CC_SHA1_CTX SHA_CTX;
#define SHA1_Init	CC_SHA1_Init
#define SHA1_Update	CC_SHA1_Update
#define SHA1_Final	CC_SHA1_Final

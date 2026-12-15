#pragma once
#include <stddef.h>
#include <CommonCrypto/CommonCryptor.h>
typedef int32_t CCRNGStatus;
CCRNGStatus CCRandomGenerateBytes(void *bytes, size_t count);

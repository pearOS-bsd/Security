#pragma once
#include <stdint.h>
#include <stddef.h>
typedef int32_t CCCryptorStatus;
typedef uint32_t CCAlgorithm, CCOptions, CCOperation, CCMode, CCPadding, CCModeOptions;
typedef struct _CCCryptor *CCCryptorRef;
enum { kCCSuccess = 0, kCCParamError = -4300, kCCBufferTooSmall = -4301, kCCMemoryFailure = -4302, kCCAlignmentError = -4303, kCCDecodeError = -4304 };
enum { kCCEncrypt = 0, kCCDecrypt = 1 };
enum { kCCAlgorithmAES128 = 0, kCCAlgorithmAES = 0 };
enum { kCCOptionPKCS7Padding = 1, kCCOptionECBMode = 2 };

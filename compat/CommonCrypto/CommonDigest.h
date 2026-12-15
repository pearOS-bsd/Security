#pragma once
#include <stdint.h>
#define CC_SHA1_DIGEST_LENGTH 20
#define CC_SHA224_DIGEST_LENGTH 28
#define CC_SHA256_DIGEST_LENGTH 32
#define CC_SHA384_DIGEST_LENGTH 48
#define CC_SHA512_DIGEST_LENGTH 64
#define CC_MD5_DIGEST_LENGTH 16
typedef uint32_t CC_LONG;
typedef struct CC_SHA1state_st { uint32_t h0,h1,h2,h3,h4,Nl,Nh,data[16],num; } CC_SHA1_CTX;
typedef struct CC_SHA256state_st { uint32_t count[2], hash[8], wbuf[16]; } CC_SHA256_CTX;
typedef struct CC_SHA512state_st { uint64_t count[2], hash[8], wbuf[16]; } CC_SHA512_CTX;
typedef CC_SHA512_CTX CC_SHA384_CTX;
#define H(n) int CC_##n##_Init(CC_##n##_CTX *c); int CC_##n##_Update(CC_##n##_CTX *c, const void *d, CC_LONG l); int CC_##n##_Final(unsigned char *md, CC_##n##_CTX *c); unsigned char *CC_##n(const void *d, CC_LONG l, unsigned char *md)
H(SHA1); H(SHA256); H(SHA384); H(SHA512);
#undef H
unsigned char *CC_SHA224(const void *d, CC_LONG l, unsigned char *md);
unsigned char *CC_MD5(const void *d, CC_LONG l, unsigned char *md);

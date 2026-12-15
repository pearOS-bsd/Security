#pragma once
#include <stdint.h>
#include <stddef.h>
typedef uint32_t CNcrc;
typedef int CNStatus;
#define kCN_CRC_64_ECMA_182 64
CNStatus CNCRC(CNcrc alg, const void *in, size_t len, uint64_t *crc);

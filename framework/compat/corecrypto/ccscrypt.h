/* scrypt of libcorecrypto.  BSD-2-Clause. */
#pragma once
#include <stddef.h>
#include <stdint.h>
int64_t ccscrypt_storage_size(uint64_t N, uint32_t r, uint32_t p);
int ccscrypt(size_t password_len, const uint8_t *password, size_t salt_len, const uint8_t *salt, void *buffer, uint64_t N, uint32_t r, uint32_t p, size_t out_len, uint8_t *out);

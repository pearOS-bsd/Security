/* corecrypto's PBKDF2 (declaration of ours, from SecEMCS.m). */
#pragma once
#include <corecrypto/ccdigest.h>
int ccpbkdf2_hmac(const struct ccdigest_info *di, size_t password_len, const void *password, size_t salt_len, const void *salt, size_t iterations, size_t dk_len, void *dk);

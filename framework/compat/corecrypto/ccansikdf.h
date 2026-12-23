/* corecrypto's ANSI X9.63 key derivation (declaration of ours, from SecKeyAdaptors.m). */
#pragma once
#include <corecrypto/ccdigest.h>
int ccansikdf_x963(const struct ccdigest_info *di, size_t z_len, const unsigned char *z, size_t sharedinfo_len, const unsigned char *sharedinfo, size_t key_len, uint8_t *key);

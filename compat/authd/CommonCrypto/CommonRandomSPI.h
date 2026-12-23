/* SPDX-License-Identifier: BSD-2-Clause
 * CommonRandomSPI.h of Apple's CommonCrypto (SPI part used by authd): implemented by libcommonCrypto of the system. */
#pragma once
#include <stddef.h>
#include <CommonCrypto/CommonCryptor.h>
#include <stdint.h>
typedef const struct __CCRandom *CCRandomRef;
extern CCRandomRef kCCRandomDefault;
int CCRandomCopyBytes(CCRandomRef rnd, void *bytes, size_t count);
#ifndef kCCSuccess
#define kCCSuccess 0
#endif

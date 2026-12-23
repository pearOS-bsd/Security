/* Apple's OpenSSL copy includes it for the key type only; the RC4 code of the CSP is CommonCrypto's. */
#pragma once
typedef struct rc4_key_st { unsigned int x, y; unsigned int data[256]; } RC4_KEY;

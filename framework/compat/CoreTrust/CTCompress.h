/* libCoreTrust's certificate compression, as SecCertificate.c calls it. */
#pragma once
#include <stddef.h>
#include <stdint.h>
int CTCompressComputeBufferSize(const uint8_t *cert, size_t length, size_t *compressedLength);
int CTCompress(const uint8_t *cert, size_t length, uint8_t *out, size_t outLength);
int CTDecompressComputeBufferSize(const uint8_t *compressed, size_t length, size_t *certLength);
int CTDecompress(const uint8_t *compressed, size_t length, uint8_t *out, size_t outLength);

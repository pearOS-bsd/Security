/* CoreTLS's tls_types.h (Apple, not open): what sslTypes.h and SecureTransportPriv.h need, written for pearOS from their uses (a buffer, a protocol version number). */
#pragma once
#include <stddef.h>
#include <stdint.h>
typedef struct { size_t length; uint8_t *data; } tls_buffer;
typedef uint16_t tls_protocol_version;
typedef uint16_t tls_cipher_suite;

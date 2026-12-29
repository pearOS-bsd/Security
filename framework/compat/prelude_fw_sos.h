/* Constants and types the SOS and sec_protocol files take from closed headers.  BSD-2-Clause. */
#pragma once
#include <netinet/in.h>
/* disassembly of SOSGenerateDeviceBackupFullKey in macOS 26.7.2: the flags argument of ccec_generate_key_deterministic is 0x19 */
#define CCEC_GENKEY_DETERMINISTIC_SECBKP 0x19
union sockaddr_in_4_6 { struct sockaddr sa; struct sockaddr_in sin; struct sockaddr_in6 sin6; };
/* os/signpost_private.h: a marker inside the signpost format strings */
#define OS_SIGNPOST_ENABLE_TELEMETRY ""
/* disassembly of RKBackupCreateECKey (macOS 26.7.2): flags 9 */
#define CCEC_GENKEY_DETERMINISTIC_COMPACT 0x09

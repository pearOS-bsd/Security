/* libamfi.dylib's launch constraint check, the one call of SecTask.c.  The layout (int code, 1024 byte message, audit token by value) and the code
 * values 0..5 are the ones of SecTaskValidateForLightweightCodeRequirementData in the Mac's Security.framework (0x404 byte buffer, the OSStatus table
 * -67671, -67677, -909, -909, ESRCH, -50; docs development/SECURITY-FRAMEWORK.md). */
#pragma once
#include <mach/message.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef enum { AICMR_MATCH = 0, AICMR_NOMATCH, AICMR_PARSE_ERROR, AICMR_EXECUTE_ERROR, AICMR_NO_PROCESS, AICMR_INVALID_ARGS } amfi_interface_constraint_match_error_t;
typedef struct {
	amfi_interface_constraint_match_error_t error_code;
	char error_msg[1024];
} amfi_interface_constraint_match_result_t;
bool amfi_launch_constraint_matches_process(audit_token_t token, const uint8_t *requirement, size_t length, amfi_interface_constraint_match_result_t *result);
#ifdef __cplusplus
extern "C" {
#endif
int amfi_interface_cdhash_in_trustcache(const uint8_t *cdhash, size_t length, uint64_t *result);	/* libmis / libxpc */
#ifdef __cplusplus
}
#endif

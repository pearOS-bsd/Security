/* The calls of libsystem_sandbox that trustd names (no Seatbelt on pearOS).  SPDX-License-Identifier: BSD-2-Clause */
#pragma once
#include <stdint.h>
#include <mach/message.h>
#include <sys/types.h>
#define SANDBOX_NAMED 0x0001
int sandbox_init_with_parameters(const char *profile, uint64_t flags, const char *const parameters[], char **errorbuf);
int sandbox_init(const char *profile, uint64_t flags, char **errorbuf);
void sandbox_free_error(char *errorbuf);
int sandbox_check(pid_t pid, const char *operation, int type, ...);
#define SANDBOX_CHECK_NO_REPORT 0x40000000
#define SANDBOX_FILTER_RIGHT_NAME 14
int sandbox_check_by_audit_token(audit_token_t, const char *operation, int type, ...);

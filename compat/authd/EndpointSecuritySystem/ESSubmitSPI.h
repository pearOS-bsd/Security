/* SPDX-License-Identifier: BSD-2-Clause
 * The Endpoint Security submission SPI that authd (engine.m) calls through weak imports of libEndpointSecuritySystem; written from its use there. */
#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <mach/message.h>
#include <Security/Authorization.h>
typedef enum { ESS_AUTHORIZATION_RULE_CLASS_INVALID = 0, ESS_AUTHORIZATION_RULE_CLASS_USER, ESS_AUTHORIZATION_RULE_CLASS_RULE, ESS_AUTHORIZATION_RULE_CLASS_MECHANISM,
	ESS_AUTHORIZATION_RULE_CLASS_ALLOW, ESS_AUTHORIZATION_RULE_CLASS_DENY, ESS_AUTHORIZATION_RULE_CLASS_UNKNOWN } ess_authorization_rule_class_t;
typedef struct { const char *right_name; ess_authorization_rule_class_t rule_class; bool granted; } ess_authorization_result_t;
void ess_notify_authorization_petition(audit_token_t instigator, audit_token_t petitioner, uint32_t flags, size_t count, const char *const *rights);
void ess_notify_authorization_judgement(audit_token_t instigator, audit_token_t petitioner, int32_t status, size_t count, const ess_authorization_result_t *results);

/* What the open header tree lacks and Apple's sources take for granted (included first by build.sh).  SPDX-License-Identifier: BSD-2-Clause */
#pragma once
#include <Availability.h>
#undef __API_DEPRECATED_WITH_REPLACEMENT
#define __API_DEPRECATED_WITH_REPLACEMENT(...)
#undef __SPI_DEPRECATED_WITH_REPLACEMENT
#define __SPI_DEPRECATED_WITH_REPLACEMENT(...)
#include <stdbool.h>
#include <stdint.h>
#include <CoreFoundation/CoreFoundation.h>
#ifndef CF_ASSUME_NONNULL_BEGIN
#define CF_ASSUME_NONNULL_BEGIN _Pragma("clang assume_nonnull begin")
#define CF_ASSUME_NONNULL_END _Pragma("clang assume_nonnull end")
#endif
#ifndef CF_SWIFT_UNAVAILABLE
#define CF_SWIFT_UNAVAILABLE(msg)
#endif
#ifndef CF_SWIFT_NAME
#define CF_SWIFT_NAME(name)
#endif
#ifndef CF_REFINED_FOR_SWIFT
#define CF_REFINED_FOR_SWIFT
#endif
#ifndef CF_RETURNS_RETAINED
#define CF_RETURNS_RETAINED __attribute__((cf_returns_retained))
#define CF_RETURNS_NOT_RETAINED __attribute__((cf_returns_not_retained))
#endif
#ifndef CF_BRIDGED_TYPE
#define CF_BRIDGED_TYPE(T) __attribute__((objc_bridge(T)))
#endif
#undef CF_ENUM
#undef CF_OPTIONS
#define __CF_PICK(_1, _2, NAME, ...) NAME
#define __CF_ENUM2(type, name) type __attribute__((enum_extensibility(open))) name; enum name : type
#define __CF_ENUM1(type) enum : type
#define CF_ENUM(...) __CF_PICK(__VA_ARGS__, __CF_ENUM2, __CF_ENUM1)(__VA_ARGS__)
#define CF_OPTIONS(...) CF_ENUM(__VA_ARGS__)
#define CF_CLOSED_ENUM(...) CF_ENUM(__VA_ARGS__)
#define CF_ERROR_ENUM(domain, name) enum name
#define CF_STRING_ENUM
#define CF_EXTENSIBLE_STRING_ENUM
#define CF_TYPED_ENUM
#define CF_TYPED_EXTENSIBLE_ENUM
#undef CF_AVAILABLE
#define CF_AVAILABLE(...)
#undef CF_AVAILABLE_MAC
#define CF_AVAILABLE_MAC(...)
#undef CF_AVAILABLE_IOS
#define CF_AVAILABLE_IOS(...)
#undef CF_DEPRECATED
#define CF_DEPRECATED(...)
#undef CF_DEPRECATED_MAC
#define CF_DEPRECATED_MAC(...)
#undef CF_DEPRECATED_IOS
#define CF_DEPRECATED_IOS(...)
#undef CF_ENUM_AVAILABLE
#define CF_ENUM_AVAILABLE(...)
#undef CF_ENUM_DEPRECATED
#define CF_ENUM_DEPRECATED(...)
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#ifndef mach_task_self
extern mach_port_t mach_task_self_;
#define mach_task_self() mach_task_self_
#endif
#include <mach/mach_time.h>
#include <time.h>
#undef __OSX_AVAILABLE_STARTING
#define __OSX_AVAILABLE_STARTING(...)
#undef __OSX_AVAILABLE_BUT_DEPRECATED
#define __OSX_AVAILABLE_BUT_DEPRECATED(...)
#undef __OSX_AVAILABLE_BUT_DEPRECATED_MSG
#define __OSX_AVAILABLE_BUT_DEPRECATED_MSG(...)
#undef __OSX_AVAILABLE
#define __OSX_AVAILABLE(...)
#undef __IOS_AVAILABLE
#define __IOS_AVAILABLE(...)
#undef __OSX_DEPRECATED
#define __OSX_DEPRECATED(...)
#undef __IOS_DEPRECATED
#define __IOS_DEPRECATED(...)
#undef __IOS_PROHIBITED
#define __IOS_PROHIBITED
#undef __OSX_UNAVAILABLE
#define __OSX_UNAVAILABLE
#undef __IOS_UNAVAILABLE
#define __IOS_UNAVAILABLE
/* newer libDER than the one published last (Security-57740) */
#define DR_GenericErr ((DERReturn)DR_ParamErr)
typedef uint64_t DERLong;
/* TrustAnalytics: the codes of the trust daemon's telemetry (not collected here) */
enum { TAFatalError = 0, TARecoverableError = 1 };
enum { TAOperationRead = 0, TAOperationWrite, TAOperationCreate, TAOperationOpen };
enum { TAOCSPCache = 0, TACAIssuerCache, TAUserAnchor };
typedef int TAAnchorSource;
TAAnchorSource TAGetAnchorSource(void *builder, void *certificate);
CFStringRef TACopySigningIdentifier(void *builder);
CFStringRef TAAnchorSourceCopyDescription(TAAnchorSource source);
enum { TATrustStore = 3 };
#include <CoreFoundation/CFNotificationCenter.h>
enum { TAEventValidUpdate = 0x10 };
enum { TARevocationDb = 4 };
#include <sys/mman.h>
bool SecNetworkingAnalyticsReport(CFStringRef event_name, void *tls_analytics_attributes, CFErrorRef *error);
#include <sandbox.h>
#ifndef SANDBOX_NAMED
#define SANDBOX_NAMED 0x0001
#endif
int sandbox_init_with_parameters(const char *profile, uint64_t flags, const char *const parameters[], char **errorbuf);
typedef uint32_t AKSAssertionType_t;
#define kAKSAssertTypeOther 0
#include <CoreFoundation/CFError.h>
typedef CFStringRef CFErrorDomain;

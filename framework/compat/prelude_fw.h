/* Declarations the open header tree lacks, forced into every C and Objective-C file of the framework (BSD-2-Clause). */
#pragma once
#include <CoreFoundation/CoreFoundation.h>
#include <AvailabilityMacros.h>
#ifndef AVAILABLE_MAC_OS_X_VERSION_10_15_AND_LATER
#define AVAILABLE_MAC_OS_X_VERSION_10_15_AND_LATER
#endif
#ifdef __cplusplus
extern "C" {
#endif
extern const CFStringRef kCFURLIsApplicationKey;
CFURLRef CFCopyHomeDirectoryURL(void);
#ifdef __cplusplus
}
#endif
#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stddef.h>
bool _xpc_runtime_is_app_sandboxed(void);
bool _CFMZEnabled(void);
#ifdef __cplusplus
}
#endif
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* libsystem_sandbox: the file extension calls of DLDBListCFPref.cpp */
int64_t sandbox_consume_fs_extension(const char *token, char **path);
int sandbox_release_fs_extension(const char *token);
#ifdef __cplusplus
}
#endif

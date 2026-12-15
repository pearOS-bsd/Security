/* os_log, without logging (pearOS build of Apple's Security).  SPDX-License-Identifier: BSD-2-Clause */
#pragma once
#include <os/object.h>
#include <stdbool.h>
#include <stdint.h>
typedef struct os_log_s *os_log_t;
typedef uint8_t os_log_type_t;
#define OS_LOG_TYPE_DEFAULT ((os_log_type_t)0)
#define OS_LOG_TYPE_INFO ((os_log_type_t)1)
#define OS_LOG_TYPE_DEBUG ((os_log_type_t)2)
#define OS_LOG_TYPE_ERROR ((os_log_type_t)0x10)
#define OS_LOG_TYPE_FAULT ((os_log_type_t)0x11)
#define OS_LOG_DEFAULT ((os_log_t)0)
#define OS_LOG_DISABLED ((os_log_t)0)
static inline os_log_t os_log_create(const char *s, const char *c) { (void)s; (void)c; return OS_LOG_DEFAULT; }
static inline bool os_log_type_enabled(os_log_t l, os_log_type_t t) { (void)l; (void)t; return false; }
static inline bool os_log_info_enabled(os_log_t l) { (void)l; return false; }
static inline bool os_log_debug_enabled(os_log_t l) { (void)l; return false; }
void pearos_os_log(os_log_t l, os_log_type_t t, const char *format, ...);	/* src/log.c: errors to stderr */
#define os_log_with_type(l, t, ...) pearos_os_log((l), (t), __VA_ARGS__)
#define os_log(l, ...) pearos_os_log((l), OS_LOG_TYPE_DEFAULT, __VA_ARGS__)
#define os_log_info(l, ...) pearos_os_log((l), OS_LOG_TYPE_INFO, __VA_ARGS__)
#define os_log_debug(l, ...) pearos_os_log((l), OS_LOG_TYPE_DEBUG, __VA_ARGS__)
#define os_log_error(l, ...) pearos_os_log((l), OS_LOG_TYPE_ERROR, __VA_ARGS__)
#define os_log_fault(l, ...) pearos_os_log((l), OS_LOG_TYPE_FAULT, __VA_ARGS__)

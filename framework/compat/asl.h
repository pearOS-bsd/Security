#pragma once
#include_next <asl.h>
#include <stdarg.h>
#define ASL_OPT_STDERR 0x00000001
#ifdef __cplusplus
extern "C"
#endif
int asl_vlog(aslclient asl, aslmsg msg, int level, const char *format, __builtin_va_list ap);
int asl_log(aslclient asl, aslmsg msg, int level, const char *format, ...);

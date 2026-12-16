/* The ICU call secd's main makes (malloc zone for ICU); there is no zone here.  SPDX-License-Identifier: BSD-2-Clause */
#pragma once
#include <stddef.h>
typedef int UErrorCode;
#define U_ZERO_ERROR 0
typedef void *(*UMemAllocFn)(const void *context, size_t size);
typedef void *(*UMemReallocFn)(const void *context, void *mem, size_t size);
typedef void (*UMemFreeFn)(const void *context, void *mem);
void u_setMemoryFunctions(const void *context, UMemAllocFn *a, UMemReallocFn *r, UMemFreeFn *f, UErrorCode *status);

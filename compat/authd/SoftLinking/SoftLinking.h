/* SPDX-License-Identifier: BSD-2-Clause
 * <SoftLinking/SoftLinking.h> (Apple's private header): frameworks and symbols looked up at the first use with dlopen/dlsym, so the program starts without them.
 * Same macros and generated names as Apple's (getXClass(), soft_Name(), the framework library function), written for pearOS from their use in authd. */
#pragma once
#include <dlfcn.h>
#include <dispatch/dispatch.h>
#define SOFT_LINK_FRAMEWORK(dir, fw) \
	static void *fw##Library(void) { static void *lib; static dispatch_once_t once; \
		dispatch_once(&once, ^{ lib = dlopen("/System/Library/" #dir "/" #fw ".framework/" #fw, RTLD_LAZY | RTLD_LOCAL); }); return lib; }
#define SOFT_LINK_FUNCTION(fw, fn, softname, ret, args, callargs) \
	static ret softname args { static ret (*fp) args; static dispatch_once_t once; \
		dispatch_once(&once, ^{ void *l = fw##Library(); if (l) fp = (ret (*) args)dlsym(l, #fn); }); \
		return fp callargs; }
#ifdef __OBJC__
#include <objc/runtime.h>
#define SOFT_LINK_CLASS(fw, cls) \
	static Class get##cls##Class(void) { static Class c; static dispatch_once_t once; \
		dispatch_once(&once, ^{ if (fw##Library()) c = objc_getClass(#cls); }); return c; }
#endif

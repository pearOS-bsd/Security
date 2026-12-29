/* <SoftLinking/SoftLinking.h> (Apple's private header), the forms that Security.framework uses: a framework and its classes and constants are looked up
 * at the first use, so that Security does not link them.  Generated names as the callers use them: getXClass(), getName(), isXNameAvailable(),
 * isXAvailable().  Constants are read from the loaded framework (dlsym): no value of Apple's is copied. */
#pragma once
#include <dlfcn.h>
#include <stdbool.h>
#import <objc/runtime.h>
#define SOFT_LINK_OPTIONAL_FRAMEWORK_FOR_HEADER(fw) extern void *PearLibrary_##fw(void); extern bool is##fw##Available(void)
#define SOFT_LINK_OPTIONAL_FRAMEWORK_FOR_SOURCE(fw) \
	void *PearLibrary_##fw(void) { static void *l; if (!l) l = dlopen("/System/Library/Frameworks/" #fw ".framework/" #fw, RTLD_LAZY); return l; } \
	bool is##fw##Available(void) { return PearLibrary_##fw() != NULL; }
#define SOFT_LINK_CLASS_FOR_HEADER(fw, cls) extern Class get##cls##Class(void)
#define SOFT_LINK_CLASS_FOR_SOURCE(fw, cls) \
	Class get##cls##Class(void) { static Class c; if (!c && PearLibrary_##fw()) c = objc_getClass(#cls); return c; }
#define PEAR_SOFT_SYMBOL(fw, name) ({ static void *p_; if (!p_ && PearLibrary_##fw()) p_ = dlsym(PearLibrary_##fw(), #name); p_; })
#define SOFT_LINK_OBJECT_CONSTANT_FOR_HEADER(fw, name) extern id get##name(void); extern bool is##fw##name##Available(void)
#define SOFT_LINK_OBJECT_CONSTANT_FOR_SOURCE(fw, name) \
	id get##name(void) { void *p = PEAR_SOFT_SYMBOL(fw, name); return p ? *(__unsafe_unretained id *)p : nil; } \
	bool is##fw##name##Available(void) { return PEAR_SOFT_SYMBOL(fw, name) != NULL; }
#define SOFT_LINK_CONSTANT(fw, name, type) \
	static inline type get##name(void) { void *p = PEAR_SOFT_SYMBOL(fw, name); return p ? *(__unsafe_unretained type *)p : nil; }
#define SOFT_LINK_NONOBJECT_CONSTANT(fw, name, type) \
	static inline type get##name(void) { void *p = PEAR_SOFT_SYMBOL(fw, name); return p ? *(type *)p : (type)0; }
/* the short forms: a framework under /System/Library/<dir> and a class of it, both static to the file */
#define SOFT_LINK_FRAMEWORK(dir, fw) \
	__attribute__((unused)) static void *PearLibrary_##fw(void) { static void *l; if (!l) l = dlopen("/System/Library/" #dir "/" #fw ".framework/" #fw, RTLD_LAZY); return l; }
#define SOFT_LINK_CLASS(fw, cls) \
	static Class get_##cls##Class(void) { static Class c; if (!c && PearLibrary_##fw()) c = objc_getClass(#cls); return c; }

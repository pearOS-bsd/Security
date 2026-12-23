/* objcdump Class...: the instance variables and methods of classes of the Mac's frameworks, from the Objective-C runtime (the headers of these private classes are not open) */
#include <dlfcn.h>
#include <objc/runtime.h>
#include <stdio.h>
int main(int argc, char **argv) {
	static const char *fw[] = { "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", "/System/Library/Frameworks/Security.framework/Versions/A/Security",
		"/System/Library/Frameworks/SecurityFoundation.framework/Versions/A/SecurityFoundation", "/System/Library/PrivateFrameworks/ProtocolBuffer.framework/Versions/A/ProtocolBuffer", 0 };
	for (int i = 0; fw[i]; i++) if (!dlopen(fw[i], RTLD_NOW)) printf("dlopen %s: %s\n", fw[i], dlerror());
	for (int a = 1; a < argc; a++) {
		Class c = objc_getClass(argv[a]);
		if (!c) { printf("%s: no such class\n", argv[a]); continue; }
		printf("@interface %s : %s\n", argv[a], class_getSuperclass(c) ? class_getName(class_getSuperclass(c)) : "-");
		unsigned n = 0; Ivar *iv = class_copyIvarList(c, &n);
		for (unsigned i = 0; i < n; i++) printf("  ivar %s %s @%ld\n", ivar_getName(iv[i]), ivar_getTypeEncoding(iv[i]), (long)ivar_getOffset(iv[i]));
		Method *m = class_copyMethodList(c, &n);
		for (unsigned i = 0; i < n; i++) printf("  - %s  %s\n", sel_getName(method_getName(m[i])), method_getTypeEncoding(m[i]));
		m = class_copyMethodList(object_getClass(c), &n);
		for (unsigned i = 0; i < n; i++) printf("  + %s  %s\n", sel_getName(method_getName(m[i])), method_getTypeEncoding(m[i]));
	}
	return 0;
}

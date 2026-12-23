/* symcheck-sd (more libraries, for securityd): reads symbol names (as nm -u prints them) on stdin and prints those that no library of the system exports.  SPDX-License-Identifier: BSD-2-Clause */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

int main(void) {
	static const char *libs[] = { "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation",
		"/System/Library/Frameworks/Security.framework/Versions/A/Security", "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation",
		"/usr/lib/libsqlite3.dylib", "/usr/lib/libz.1.dylib", "/usr/lib/libobjc.A.dylib", "/usr/lib/libbsm.0.dylib", "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit", "/usr/lib/libc++.1.dylib", "/System/Library/PrivateFrameworks/AppleKeyStore.framework/Versions/A/AppleKeyStore", "/System/Library/PrivateFrameworks/CoreAnalytics.framework/Versions/A/CoreAnalytics", "/usr/lib/libxar.1.dylib", "/System/Library/PrivateFrameworks/CrashReporterSupport.framework/Versions/A/CrashReporterSupport", "/System/Library/PrivateFrameworks/MessageSecurity.framework/Versions/A/MessageSecurity" };
	for (unsigned i = 0; i < sizeof libs / sizeof *libs; i++)
		if (!dlopen(libs[i], RTLD_NOW | RTLD_GLOBAL)) fprintf(stderr, "no %s: %s\n", libs[i], dlerror());
	char line[512];
	int missing = 0, total = 0;
	while (fgets(line, sizeof line, stdin)) {
		line[strcspn(line, "\n")] = 0;
		const char *n = strrchr(line, ' ');
		n = n ? n + 1 : line;
		if (*n != '_') continue;
		total++;
		if (!dlsym(RTLD_DEFAULT, n + 1)) { puts(n); missing++; }
	}
	fprintf(stderr, "%d of %d symbols missing\n", missing, total);
	return missing != 0;
}

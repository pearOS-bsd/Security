/* symprobe < names: which of the symbols (one per line, with the leading underscore of nm) the loaded frameworks of the Mac's cache export.  Prints the missing ones. */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
int main(void) {
	char l[512];
	dlopen("/System/Library/Frameworks/Security.framework/Versions/A/Security", RTLD_NOW);
	dlopen("/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", RTLD_NOW);
	dlopen("/System/Library/Frameworks/SystemConfiguration.framework/Versions/A/SystemConfiguration", RTLD_NOW);
	dlopen("/System/Library/PrivateFrameworks/ProtocolBuffer.framework/Versions/A/ProtocolBuffer", RTLD_NOW);
	dlopen("/System/Library/Frameworks/SecurityFoundation.framework/Versions/A/SecurityFoundation", RTLD_NOW);
	dlopen("/usr/lib/system/libcommonCrypto.dylib", RTLD_NOW);
	while (fgets(l, sizeof l, stdin)) {
		l[strcspn(l, "\n ")] = 0;
		if (l[0] == '_' && l[1] && !dlsym(RTLD_DEFAULT, l + 1)) puts(l);
	}
	return 0;
}

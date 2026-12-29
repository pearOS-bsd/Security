/* The entitlements a program sees of itself through SecTask (BSD-2-Clause). */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecTask.h>
#include <stdio.h>
#include <unistd.h>
int csops(int pid, unsigned int ops, void *addr, size_t size);
int main(void)
{
	static char blob[65536]; int r = csops(getpid(), 7, blob, sizeof(blob));
	printf("csops entitlements %d %.200s\n", r, r ? "" : blob + 8);
	SecTaskRef t = SecTaskCreateFromSelf(NULL);
	CFTypeRef v = t ? SecTaskCopyValueForEntitlement(t, CFSTR("com.apple.application-identifier"), NULL) : NULL;
	printf("SecTask application-identifier %s\n", v ? CFStringGetCStringPtr(v, kCFStringEncodingUTF8) : "(none)");
	return 0;
}

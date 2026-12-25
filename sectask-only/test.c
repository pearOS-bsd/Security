// The entitlements of this process by the two calls, printed; linked once with Apple's Security and once with sectask.c: same lines
#include <CoreFoundation/CoreFoundation.h>

extern CFTypeRef SecTaskCreateFromSelf(CFAllocatorRef);
extern CFTypeRef SecTaskCopyValueForEntitlement(CFTypeRef, CFStringRef, CFErrorRef *);

int main(void)
{
	const char *names[] = { "com.pearos.test.bool", "com.pearos.test.array", "com.pearos.test.missing" };
	CFTypeRef task = SecTaskCreateFromSelf(kCFAllocatorDefault);
	for (int i = 0; i < 3; i++) {
		CFErrorRef error = NULL;
		CFStringRef name = CFStringCreateWithCString(NULL, names[i], kCFStringEncodingUTF8);
		CFTypeRef value = SecTaskCopyValueForEntitlement(task, name, &error);
		char line[512] = "(none)";
		if (value) CFStringGetCString(CFCopyDescription(value), line, sizeof line, kCFStringEncodingUTF8);
		char *p = line, *q = line;		/* without the addresses */
		while (*q) if (q[0] == '0' && q[1] == 'x') { q += 2; while ((*q >= '0' && *q <= '9') || (*q >= 'a' && *q <= 'f')) q++; } else *p++ = *q++;
		*p = 0;
		printf("%s: %s error=%d\n", names[i], line, error != NULL);
	}
	CFRelease(task);
	return 0;
}

// SPDX-License-Identifier: BSD-2-Clause
// libMobileGestalt.dylib: MGCopyAnswer for the questions Security and SystemConfiguration ask, answered from the machine.  A question this library
// does not know has no answer (NULL), as the Mac answers an unknown one.  libs/test compares with the Mac's library.
#include <CoreFoundation/CoreFoundation.h>
#include "iokit.h"
#include <sys/sysctl.h>
#include <ctype.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

static CFTypeRef system_version(CFStringRef key) {
	CFURLRef u = CFURLCreateWithFileSystemPath(NULL, CFSTR("/System/Library/CoreServices/SystemVersion.plist"), kCFURLPOSIXPathStyle, false);
	CFReadStreamRef in = CFReadStreamCreateWithFile(NULL, u);
	CFTypeRef v = NULL;
	CFRelease(u);
	if (in && CFReadStreamOpen(in)) {
		CFPropertyListRef p = CFPropertyListCreateWithStream(NULL, in, 0, kCFPropertyListImmutable, NULL, NULL);
		if (p) {
			if (CFGetTypeID(p) == CFDictionaryGetTypeID() && (v = CFDictionaryGetValue(p, key))) CFRetain(v);
			CFRelease(p);
		}
		CFReadStreamClose(in);
	}
	if (in) CFRelease(in);
	return v;
}
static CFTypeRef platform(CFStringRef key) {
	io_service_t s = IOServiceGetMatchingService(0, IOServiceMatching("IOPlatformExpertDevice"));
	if (!s) return NULL;
	CFTypeRef v = IORegistryEntryCreateCFProperty(s, key, NULL, 0);
	IOObjectRelease(s);
	return v;
}

// an Intel Mac's device identifier: the platform UUID in lower case without dashes, then eight zeros
static CFTypeRef device_id(void) {
	CFTypeRef u = platform(CFSTR("IOPlatformUUID"));
	char in[64], out[64];
	size_t n = 0;
	bool ok = u && CFGetTypeID(u) == CFStringGetTypeID() && CFStringGetCString(u, in, sizeof(in), kCFStringEncodingASCII);
	if (u) CFRelease(u);
	if (!ok) return NULL;
	for (char *p = in; *p && n < 32; p++) if (*p != '-') out[n++] = tolower((unsigned char)*p);
	snprintf(out + n, sizeof(out) - n, "00000000");
	return CFStringCreateWithCString(NULL, out, kCFStringEncodingASCII);
}

__attribute__((visibility("default"))) CFTypeRef MGCopyAnswer(CFStringRef q, CFDictionaryRef options) {
	(void)options;
	if (!q) return NULL;
#define Q(s) CFEqual(q, CFSTR(s))
	if (Q("ProductVersion")) return system_version(CFSTR("ProductVersion"));
	if (Q("BuildVersion")) return system_version(CFSTR("ProductBuildVersion"));
	if (Q("ProductName")) return system_version(CFSTR("ProductName"));
	if (Q("ReleaseType")) return system_version(CFSTR("ReleaseType"));	// absent on a release system
	if (Q("ProductType")) {
		char m[128];
		size_t n = sizeof(m);
		return sysctlbyname("hw.model", m, &n, NULL, 0) ? NULL : CFStringCreateWithCString(NULL, m, kCFStringEncodingUTF8);
	}
	if (Q("SerialNumber")) return platform(CFSTR("IOPlatformSerialNumber"));
	if (Q("UniqueDeviceID")) return device_id();
	if (Q("DeviceName") || Q("DeviceClass")) return CFSTR("Mac");
	if (Q("DeviceClassNumber")) { int n = 9; return CFNumberCreate(NULL, kCFNumberSInt32Type, &n); }
	if (Q("HasSEP") || Q("HasPKA")) return CFRetain(kCFBooleanFalse);	// no Secure Enclave
#undef Q
	return NULL;
}

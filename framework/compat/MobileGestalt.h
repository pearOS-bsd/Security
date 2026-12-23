/* libMobileGestalt.dylib (in the Mac's shared cache): the one call Security makes. */
#pragma once
#include <CoreFoundation/CoreFoundation.h>
CFTypeRef MGCopyAnswer(CFStringRef question, CFDictionaryRef options);
#define kMGQReleaseType CFSTR("ReleaseType")

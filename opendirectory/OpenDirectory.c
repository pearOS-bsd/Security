/* SPDX-License-Identifier: BSD-2-Clause
 * OpenDirectory.framework: the umbrella.  It re-exports CFOpenDirectory (the C interface) and has these constants of its own.  The
 * Objective-C classes (ODSession, ODNode, ...) are not done: dyld reports the missing class to a program that wants them. */
typedef const struct __CFString *CFStringRef;
#define K(n, v) __attribute__((visibility("default"))) const CFStringRef n = (CFStringRef)__builtin___CFStringMakeConstantString(v);
K(ODFrameworkErrorDomain, "com.apple.OpenDirectory")
K(ODSessionProxyAddress, "ProxyAddress")
K(ODSessionProxyPassword, "ProxyPassword")
K(ODSessionProxyPort, "ProxyPort")
K(ODSessionProxyUsername, "ProxyUsername")
K(ODTrustTypeAnonymous, "anonymous")
K(ODTrustTypeJoined, "joined")
K(ODTrustTypeUsingCredentials, "authenticated")

/* The os_log of this build: errors and faults go to stderr (the job's log), the rest only with PEAROS_SECLOG set.  SPDX-License-Identifier: BSD-2-Clause */
#include <CoreFoundation/CoreFoundation.h>
#include <os/log.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void pearos_os_log(os_log_t l, os_log_type_t t, const char *format, ...) {
	(void)l;
	if (t < OS_LOG_TYPE_ERROR && !getenv("PEAROS_SECLOG")) return;
	/* os_log's "%{public}s" annotations are not CFString's: drop them */
	char plain[1024];
	size_t o = 0;
	for (const char *p = format; *p && o < sizeof plain - 1; p++) {
		plain[o++] = *p;
		if (p[0] == '%' && p[1] == '{') {
			const char *e = strchr(p, '}');
			if (e) p = e;
		}
	}
	plain[o] = 0;
	CFStringRef f = CFStringCreateWithCString(NULL, plain, kCFStringEncodingUTF8);
	if (!f) return;
	va_list ap;
	va_start(ap, format);
	CFStringRef s = CFStringCreateWithFormatAndArguments(NULL, NULL, f, ap);
	va_end(ap);
	CFRelease(f);
	if (!s) return;
	char buf[2048];
	if (CFStringGetCString(s, buf, sizeof buf - 1, kCFStringEncodingUTF8)) {
		size_t n = strlen(buf);
		buf[n++] = '\n';
		(void)!write(2, buf, n);
	}
	CFRelease(s);
}

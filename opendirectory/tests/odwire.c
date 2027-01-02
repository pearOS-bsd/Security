/* SPDX-License-Identifier: BSD-2-Clause
 * Test helper for macOS (DYLD_INSERT_LIBRARIES): writes every request the OpenDirectory framework sends to
 * com.apple.system.opendirectoryd.api into the file ODWIRE_LOG, one line a request, so that the requests of Apple's framework and
 * of ours can be compared.  UUIDs, sessions and client ids are left out: they differ from run to run.
 *   clang -dynamiclib odwire.c -o odwire.dylib -framework CoreFoundation */
#include <CoreFoundation/CoreFoundation.h>
#include <xpc/xpc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void value(FILE *f, CFTypeRef v);

static int by_name(const void *a, const void *b) { return CFStringCompare(*(const CFStringRef *)a, *(const CFStringRef *)b, 0); }

static void
sorted_array(FILE *f, CFArrayRef v)	/* the attributes asked for are a set: their order is chance */
{
	CFMutableArrayRef a = CFArrayCreateMutableCopy(0, 0, v);

	CFArraySortValues(a, CFRangeMake(0, CFArrayGetCount(a)), (CFComparatorFunction)CFStringCompare, 0);
	value(f, a);
	CFRelease(a);
}

static void
value(FILE *f, CFTypeRef v)
{
	CFTypeID t = CFGetTypeID(v);
	CFIndex i, n;

	if (t == CFStringGetTypeID()) {
		char b[2048];
		if (!CFStringGetCString(v, b, sizeof(b), kCFStringEncodingUTF8)) strcpy(b, "?");
		fprintf(f, "\"%s\"", b);
	} else if (t == CFBooleanGetTypeID()) {
		fprintf(f, CFBooleanGetValue(v) ? "true" : "false");
	} else if (t == CFNumberGetTypeID()) {
		long long x = 0;
		CFNumberGetValue(v, kCFNumberSInt64Type, &x);
		fprintf(f, "%lld", x);
	} else if (t == CFDataGetTypeID()) {
		fprintf(f, "data(%ld)", (long)CFDataGetLength(v));
	} else if (t == CFArrayGetTypeID()) {
		fputc('[', f);
		for (i = 0; i < CFArrayGetCount(v); i++) { if (i) fputc(',', f); value(f, CFArrayGetValueAtIndex(v, i)); }
		fputc(']', f);
	} else if (t == CFDictionaryGetTypeID()) {
		const void **k, **sorted;
		n = CFDictionaryGetCount(v);
		k = calloc((size_t)n + 1, sizeof(*k)); sorted = calloc((size_t)n + 1, sizeof(*k));
		CFDictionaryGetKeysAndValues(v, k, 0);
		memcpy(sorted, k, (size_t)n * sizeof(*k));
		qsort(sorted, (size_t)n, sizeof(*k), by_name);
		fputc('{', f);
		for (i = 0; i < n; i++) { if (i) fputc(',', f); value(f, sorted[i]); fputc(':', f);
			if (CFStringCompare(sorted[i], CFSTR("returnattribs"), 0) == 0) sorted_array(f, CFDictionaryGetValue(v, sorted[i]));
			else value(f, CFDictionaryGetValue(v, sorted[i])); }
		fputc('}', f);
		free(k); free(sorted);
	} else {
		fprintf(f, "<other>");
	}
}

static void
wire_send(xpc_connection_t c, xpc_object_t m)
{
	const char *log = getenv("ODWIRE_LOG");
	size_t len = 0;
	const void *p = xpc_get_type(m) == XPC_TYPE_DICTIONARY ? xpc_dictionary_get_data(m, "request", &len) : 0;

	if (log && p && len) {
		CFDataRef d = CFDataCreate(0, p, (CFIndex)len);
		CFPropertyListRef q = CFPropertyListCreateWithData(0, d, 0, 0, 0);
		FILE *f = fopen(log, "a");
		if (q && f) { value(f, q); fputc('\n', f); }
		if (f) fclose(f);
		if (q) CFRelease(q);
		CFRelease(d);
	}
	xpc_connection_send_message(c, m);
}

__attribute__((used, section("__DATA,__interpose"))) static const struct { const void *new_, *old; } interpose[] = {
	{ (const void *)wire_send, (const void *)xpc_connection_send_message },
};

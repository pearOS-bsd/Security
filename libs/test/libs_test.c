// SPDX-License-Identifier: BSD-2-Clause
// The closed libraries of the shared cache that libs/ rebuilds, asked the same questions.  The same program runs with Apple's (on macOS) and with
// ours (DYLD_LIBRARY_PATH / DYLD_FRAMEWORK_PATH, or a root without the cache); libs.macos26.txt is the output on macOS 26.7.2.
//   clang -fblocks libs_test.c -o libs_test -framework CoreFoundation
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>

static void *lib;
static void *sym(const char *n) { void *p = lib ? dlsym(lib, n) : NULL; if (!p) { printf("no %s\n", n); exit(1); } return p; }
static void open_lib(const char *path) { lib = dlopen(path, RTLD_NOW); if (!lib) printf("no %s\n", path); }
static void hex(const char *what, const uint8_t *p, size_t n) { printf("%s", what); for (size_t i = 0; i < n; i++) printf("%02x", p[i]); printf("\n"); }
static void show(const char *what, CFTypeRef v) {
	char b[2048] = "(null)";
	int n;
	if (v && CFGetTypeID(v) == CFBooleanGetTypeID()) { printf("%s %s\n", what, CFBooleanGetValue(v) ? "true" : "false"); return; }
	if (v && CFGetTypeID(v) == CFNumberGetTypeID() && CFNumberGetValue(v, kCFNumberIntType, &n)) { printf("%s %d\n", what, n); return; }
	if (v) {
		CFStringRef s = CFGetTypeID(v) == CFStringGetTypeID() ? CFRetain(v) : CFCopyDescription(v);
		CFStringGetCString(s, b, sizeof(b), kCFStringEncodingUTF8);
		CFRelease(s);
	}
	printf("%s %s\n", what, b);
}
static CFDictionaryRef dict(CFIndex n, const void **k, const void **v) { return CFDictionaryCreate(NULL, k, v, n, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks); }

typedef const struct CEError *CEError_t;
typedef struct { int64_t version; const uint8_t *blob, *blob_end; } CEValidationResult;
typedef struct { int64_t type; int64_t value; size_t length; bool pair; } CEElement;

static void ce(void) {
	open_lib("/usr/lib/libCoreEntitlements.dylib");
	CEError_t (*serialize)(const void *, CFDictionaryRef, CFDataRef *) = sym("CESerializeCFDictionary");
	CEError_t (*validate)(const void *, CEValidationResult *, const uint8_t *, const uint8_t *) = sym("CEValidate");
	CEError_t (*acquire)(const void *, CEValidationResult, void *) = sym("CEAcquireUnmanagedContext");
	CEError_t (*to_cf)(void *, CFMutableDictionaryRef *) = sym("CEQueryContextToCFDictionary");
	CEError_t (*size_de)(void *, size_t *) = sym("CESizeDeserialization");
	CEError_t (*de)(void *, CEElement *, size_t) = sym("CEDeserialize");
	CEError_t (*size_xml)(CEElement *, size_t, size_t *) = sym("CESizeXMLSerialization");
	CEError_t (*to_xml)(const void *, CEElement *, size_t, uint8_t *, uint8_t *) = sym("CESerializeXML");
	bool (*accel)(void *) = sym("CEContextIsAccelerated");
	const void *rt = *(const void **)sym("CECRuntime");
	CEError_t ok = *(CEError_t *)sym("kCENoError");

	int64_t big = -129, small = 128;
	const void *ak[] = { CFSTR("z"), CFSTR("a<&>") }, *av[] = { CFSTR("v"), kCFBooleanFalse };
	const void *items[] = { CFSTR("one"), CFNumberCreate(NULL, kCFNumberSInt64Type, &big), dict(2, ak, av) };
	uint8_t blob4[] = { 1, 2, 3, 250 };
	const void *k[] = { CFSTR("com.apple.security.app-sandbox"), CFSTR("b.list"), CFSTR("a.number"), CFSTR("B.upper"), CFSTR("é"), CFSTR("data") };
	const void *v[] = { kCFBooleanTrue, CFArrayCreate(NULL, items, 3, &kCFTypeArrayCallBacks), CFNumberCreate(NULL, kCFNumberSInt64Type, &small), CFSTR("x"), CFSTR("é"), CFDataCreate(NULL, blob4, 4) };
	for (int n = 0; n <= 6; n += n < 5 ? 5 : 1) {
		CFDataRef der = NULL;
		CEError_t e = serialize(rt, dict(n, k, v), &der);
		printf("serialize %d %s\n", n, e == ok ? "ok" : "error");
		if (e != ok) continue;
		hex("der ", CFDataGetBytePtr(der), CFDataGetLength(der));
		CEValidationResult r = { 0 };
		e = validate(rt, &r, CFDataGetBytePtr(der), CFDataGetBytePtr(der) + CFDataGetLength(der));
		printf("validate %s version %lld\n", e == ok ? "ok" : "error", (long long)r.version);
		if (e != ok) continue;
		uint64_t ctx[32] = { 0 };
		printf("acquire %s accelerated %d\n", acquire(rt, r, ctx) == ok ? "ok" : "error", accel(ctx));
		CFMutableDictionaryRef back = NULL;
		e = to_cf(ctx, &back);
		printf("dictionary %s equal %d\n", e == ok ? "ok" : "error", back && CFEqual(back, dict(n, k, v)));
		size_t count = 0;
		e = size_de(ctx, &count);
		printf("elements %s %zu\n", e == ok ? "ok" : "error", count);
		if (e != ok) continue;
		CEElement *el = calloc(count + 1, sizeof(*el));
		e = de(ctx, el, count);
		printf("deserialize %s:", e == ok ? "ok" : "error");
		for (size_t i = 0; i < count; i++) printf(" %lld/%zu%s", (long long)el[i].type, el[i].length, el[i].pair ? "p" : "");
		printf("\n");
		size_t xs = 0;
		e = size_xml(el, count, &xs);
		printf("xml size %s %zu\n", e == ok ? "ok" : "error", xs);
		if (e != ok) continue;
		uint8_t *x = calloc(xs + 1, 1);
		e = to_xml(rt, el, count, x, x + xs);
		printf("xml %s %s\n", e == ok ? "ok" : "error", x);
	}
	static const struct { const char *what; int len; uint8_t b[24]; } bad[] = {
		{ "empty", 0, { 0 } }, { "no version", 4, { 0x70, 0x02, 0xb0, 0x00 } }, { "version 2", 7, { 0x70, 0x05, 0x02, 0x01, 0x02, 0xb0, 0x00 } },
		{ "empty dictionary", 7, { 0x70, 0x05, 0x02, 0x01, 0x01, 0xb0, 0x00 } }, { "trailing", 8, { 0x70, 0x05, 0x02, 0x01, 0x01, 0xb0, 0x00, 0x00 } },
		{ "bad bool", 18, { 0x70, 0x10, 0x02, 0x01, 0x01, 0xb0, 0x0b, 0x30, 0x09, 0x0c, 0x01, 'a', 0x01, 0x01, 0x01 } },
		{ "unsorted", 23, { 0x70, 0x15, 0x02, 0x01, 0x01, 0xb0, 0x10, 0x30, 0x06, 0x0c, 0x01, 'b', 0x01, 0x01, 0xff, 0x30, 0x06, 0x0c, 0x01, 'a', 0x01, 0x01, 0xff } } };
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		CEValidationResult r = { 0 };
		printf("validate %s: %s\n", bad[i].what, validate(rt, &r, bad[i].b, bad[i].b + bad[i].len) == ok ? "ok" : "error");
	}
}

int main(void) {
	setvbuf(stdout, NULL, _IOLBF, 0);
	ce();
	open_lib("/usr/lib/libMobileGestalt.dylib");
	CFTypeRef (*mg)(CFStringRef, CFDictionaryRef) = sym("MGCopyAnswer");
	const char *q[] = { "ProductVersion", "BuildVersion", "ProductName", "ReleaseType", "ProductType", "SerialNumber", "UniqueDeviceID", "DeviceName", "DeviceClass", "DeviceClassNumber", "HasSEP", "HasPKA", "NoSuchQuestion" };
	for (size_t i = 0; i < sizeof(q) / sizeof(q[0]); i++) show(q[i], mg(CFStringCreateWithCString(NULL, q[i], kCFStringEncodingUTF8), NULL));

	open_lib("/System/Library/PrivateFrameworks/AppleFSCompression.framework/Versions/A/AppleFSCompression");
	int (*info)(const char *, void *) = sym("queryCompressionInfo");
	show("compression types key", *(CFStringRef *)sym("kAFSCCompressionTypes"));
	FILE *f = fopen("/tmp/libs_test.plain", "w");
	if (f) { fputs("plain\n", f); fclose(f); }
	struct { uint32_t type; uint64_t size; uint64_t rest[30]; } ci = { 99, 99, { 0 } };
	int r = info("/tmp/libs_test.plain", &ci);
	printf("compression of a plain file: %d type %u\n", r, ci.type);

	open_lib("/usr/lib/libDiagnosticMessagesClient.dylib");
	int (*log_keys)(const char *, int, ...) = sym("msgtracer_log_with_keys");
	log_keys("com.pearos.test", 5, "com.apple.message.signature", "test", NULL);
	printf("msgtracer returned\n");
	return 0;
}

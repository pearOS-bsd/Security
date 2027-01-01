// SPDX-License-Identifier: BSD-2-Clause
// libCoreEntitlements.dylib: DER entitlements.  The interface is xnu's EXTERNAL_HEADERS/CoreEntitlements (APSL, declarations only); the format is
// the one codesign writes on macOS 26.7.2:  [APPLICATION 16] { INTEGER 1, [16] { SEQUENCE { UTF8String key, value } ... } }, keys sorted bytewise,
// values BOOLEAN, INTEGER, UTF8String, OCTET STRING, SEQUENCE (array) and [16] (dictionary).  libs/test compares with the Mac's library.
#define CORE_ENTITLEMENTS_I_KNOW_WHAT_IM_DOING 1
#include <CoreFoundation/CoreFoundation.h>
#include <CoreEntitlements/CoreEntitlements.h>
#include <CoreEntitlements/CoreEntitlementsPriv.h>
#include <stdlib.h>
#include <string.h>

#define EXPORT __attribute__((visibility("default")))
struct CEError { const char *name; };
#define ERR(n) static const struct CEError e##n = { #n }; EXPORT CEError_t n = &e##n;
ERR(kCENoError) ERR(kCEAPIMisuse) ERR(kCEInvalidArgument) ERR(kCEAllocationFailed) ERR(kCEMalformedEntitlements) ERR(kCEQueryCannotBeSatisfied) ERR(kCENotEligibleForAcceleration)
EXPORT const char *CEGetErrorString(CEError_t e) { return e ? e->name : "(null)"; }

static void *rt_alloc(const CERuntime_t rt, size_t n) { (void)rt; return malloc(n); }
static void rt_free(const CERuntime_t rt, void *p) { (void)rt; free(p); }
static const struct CERuntime crt = { .version = CE_RUNTIME_VERSION, .alloc = rt_alloc, .free = rt_free };
EXPORT const CERuntime_t CECRuntime = &crt;

enum { T_BOOL = 0x01, T_INT = 0x02, T_DATA = 0x04, T_STR = 0x0c, T_SEQ = 0x30, T_DICT = 0xb0, T_TOP = 0x70 };
typedef struct { uint8_t tag; const uint8_t *p, *end; } item;	// the content of one element

static bool next(const uint8_t **at, const uint8_t *end, item *it) {
	const uint8_t *p = *at;
	if (end - p < 2) return false;
	it->tag = *p++;
	size_t n = *p++;
	if (n & 0x80) {
		int k = n & 0x7f;
		if (k == 0 || k > 4 || end - p < k || *p == 0) return false;
		for (n = 0; k--; ) n = n << 8 | *p++;
		if (n < 0x80) return false;
	}
	if ((size_t)(end - p) < n) return false;
	it->p = p; it->end = p + n; *at = p + n;
	return true;
}

static int bytes_cmp(const uint8_t *a, size_t al, const uint8_t *b, size_t bl) {
	int r = memcmp(a, b, al < bl ? al : bl);
	return r ? r : al < bl ? -1 : al > bl;
}

static bool valid(item it, bool data_ok, int depth) {
	if (depth > 32) return false;
	const uint8_t *at = it.p;
	item a, b, k, prev = { 0, NULL, NULL };
	switch (it.tag) {
	case T_BOOL: return it.end - it.p == 1 && (*it.p == 0 || *it.p == 0xff);
	case T_INT: return it.end - it.p >= 1 && it.end - it.p <= 8;
	case T_STR: return true;
	case T_DATA: return data_ok;
	case T_SEQ:
		while (at < it.end) if (!next(&at, it.end, &a) || !valid(a, data_ok, depth + 1)) return false;
		return true;
	case T_DICT:
		while (at < it.end) {
			if (!next(&at, it.end, &a) || a.tag != T_SEQ) return false;
			const uint8_t *q = a.p;
			if (!next(&q, a.end, &k) || k.tag != T_STR || !next(&q, a.end, &b) || q != a.end || !valid(b, data_ok, depth + 1)) return false;
			if (prev.p && bytes_cmp(prev.p, prev.end - prev.p, k.p, k.end - k.p) >= 0) return false;
			prev = k;
		}
		return true;
	}
	return false;
}

// the dictionary element inside a validated blob (its tag byte first)
static bool dictionary(const uint8_t *blob, const uint8_t *end, const uint8_t **dict, const uint8_t **dict_end) {
	const uint8_t *at = blob, *q;
	item top, ver, d;
	if (!next(&at, end, &top) || top.tag != T_TOP) return false;
	q = top.p;
	if (!next(&q, top.end, &ver) || ver.tag != T_INT || ver.end - ver.p != 1 || *ver.p != 1) return false;
	*dict = q;
	if (!next(&q, top.end, &d) || d.tag != T_DICT || q != top.end) return false;
	*dict_end = q;
	return true;
}

EXPORT CEError_t CEValidateWithOptions(const CERuntime_t rt, CEValidationOptions *options, CEValidationResult *result, const uint8_t *blob, const uint8_t *blob_end) {
	const uint8_t *dict, *end, *at;
	item d;
	(void)rt;
	if (!result || !blob || blob_end < blob) return kCEInvalidArgument;
	result->version = kCEVersionInvalid; result->blob = NULL; result->blob_end = NULL;
	if (!dictionary(blob, blob_end, &dict, &end)) return kCEMalformedEntitlements;
	at = dict;
	if (!next(&at, end, &d) || !valid(d, options && options->allow_data_elements, 0)) return kCEMalformedEntitlements;
	result->version = kCEVersionOne; result->blob = blob; result->blob_end = blob_end;
	return kCENoError;
}
EXPORT CEError_t CEValidate(const CERuntime_t rt, CEValidationResult *result, const uint8_t *blob, const uint8_t *blob_end) {
	return CEValidateWithOptions(rt, NULL, result, blob, blob_end);
}

EXPORT CEError_t CEAcquireUnmanagedContext(const CERuntime_t rt, CEValidationResult v, struct CEQueryContext *ctx) {
	const uint8_t *dict, *end;
	if (!ctx) return kCEInvalidArgument;
	if (v.version != kCEVersionOne || !dictionary(v.blob, v.blob_end, &dict, &end)) return kCEAPIMisuse;
	memset(ctx, 0, sizeof(*ctx));
	ctx->der_context.runtime = rt; ctx->der_context.dictionary_tag = T_DICT; ctx->der_context.sorted = true; ctx->der_context.valid = true;
	ctx->der_context.state.der_start = dict; ctx->der_context.state.der_end = end;
	return kCENoError;
}
EXPORT bool CEContextIsAccelerated(CEQueryContext_t ctx) { (void)ctx; return false; }	// no index is ever built here

static bool root(CEQueryContext_t ctx, item *d) {
	if (!ctx || !ctx->der_context.valid) return false;
	const uint8_t *at = ctx->der_context.state.der_start;
	return next(&at, ctx->der_context.state.der_end, d) && d->tag == T_DICT;
}
static int64_t integer(item it) {
	uint64_t v = (*it.p & 0x80) ? ~0ULL : 0;
	while (it.p < it.end) v = v << 8 | *it.p++;
	return (int64_t)v;
}

// ---- to CoreFoundation and back
static CFTypeRef copy_cf(item it) {
	const uint8_t *at = it.p;
	item a, b, k;
	int64_t n;
	switch (it.tag) {
	case T_BOOL: return CFRetain(*it.p ? kCFBooleanTrue : kCFBooleanFalse);
	case T_INT: n = integer(it); return CFNumberCreate(NULL, kCFNumberSInt64Type, &n);
	case T_STR: return CFStringCreateWithBytes(NULL, it.p, it.end - it.p, kCFStringEncodingUTF8, false);
	case T_DATA: return CFDataCreate(NULL, it.p, it.end - it.p);
	case T_SEQ: {
		CFMutableArrayRef r = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
		while (at < it.end && next(&at, it.end, &a)) {
			CFTypeRef v = copy_cf(a);
			if (!v) { CFRelease(r); return NULL; }
			CFArrayAppendValue(r, v); CFRelease(v);
		}
		return r;
	}
	case T_DICT: {
		CFMutableDictionaryRef r = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
		while (at < it.end && next(&at, it.end, &a)) {
			const uint8_t *q = a.p;
			next(&q, a.end, &k); next(&q, a.end, &b);
			CFStringRef key = (CFStringRef)copy_cf(k);
			CFTypeRef v = copy_cf(b);
			if (!key || !v) { if (key) CFRelease(key); if (v) CFRelease(v); CFRelease(r); return NULL; }
			CFDictionarySetValue(r, key, v); CFRelease(key); CFRelease(v);
		}
		return r;
	}
	}
	return NULL;
}
EXPORT CEError_t CEQueryContextToCFDictionary(CEQueryContext_t ctx, CFMutableDictionaryRef *out) {
	item d;
	if (!out) return kCEInvalidArgument;
	if (!root(ctx, &d)) return kCEAPIMisuse;
	*out = (CFMutableDictionaryRef)copy_cf(d);
	return *out ? kCENoError : kCEMalformedEntitlements;
}

static void put(CFMutableDataRef out, uint8_t tag, const void *p, size_t n) {
	uint8_t h[10];
	int l = 0, k = 0;
	h[l++] = tag;
	if (n < 0x80) h[l++] = (uint8_t)n;
	else {
		for (size_t m = n; m; m >>= 8) k++;
		h[l++] = 0x80 | k;
		while (k--) h[l++] = (uint8_t)(n >> (8 * k));
	}
	CFDataAppendBytes(out, h, l);
	if (n) CFDataAppendBytes(out, p, n);
}
typedef struct { uint8_t *key; size_t len; CFTypeRef value; } pair;
static int pair_cmp(const void *a, const void *b) {
	const pair *x = a, *y = b;
	return bytes_cmp(x->key, x->len, y->key, y->len);
}
static bool encode(CFTypeRef v, CFMutableDataRef out, int depth);
static bool encode_string(CFStringRef s, uint8_t **bytes, size_t *len) {
	CFIndex need = 0, n = CFStringGetLength(s);
	if (CFStringGetBytes(s, CFRangeMake(0, n), kCFStringEncodingUTF8, 0, false, NULL, 0, &need) != n) return false;
	if (!(*bytes = malloc(need + 1))) return false;
	CFStringGetBytes(s, CFRangeMake(0, n), kCFStringEncodingUTF8, 0, false, *bytes, need, NULL);
	*len = need;
	return true;
}
static bool encode(CFTypeRef v, CFMutableDataRef out, int depth) {
	CFTypeID t = CFGetTypeID(v);
	if (depth > 32) return false;
	if (t == CFBooleanGetTypeID()) { uint8_t b = CFBooleanGetValue(v) ? 0xff : 0; put(out, T_BOOL, &b, 1); return true; }
	if (t == CFNumberGetTypeID()) {
		int64_t n;
		uint8_t b[8];
		int first = 0;
		if (CFNumberIsFloatType(v) || !CFNumberGetValue(v, kCFNumberSInt64Type, &n)) return false;
		for (int i = 0; i < 8; i++) b[i] = (uint8_t)((uint64_t)n >> (56 - 8 * i));
		while (first < 7 && ((b[first] == 0 && !(b[first + 1] & 0x80)) || (b[first] == 0xff && (b[first + 1] & 0x80)))) first++;
		put(out, T_INT, b + first, 8 - first);
		return true;
	}
	if (t == CFStringGetTypeID()) {
		uint8_t *s;
		size_t n;
		if (!encode_string(v, &s, &n)) return false;
		put(out, T_STR, s, n); free(s);
		return true;
	}
	CFMutableDataRef body = CFDataCreateMutable(NULL, 0);
	bool ok = true;
	if (t == CFArrayGetTypeID()) {
		for (CFIndex i = 0; ok && i < CFArrayGetCount(v); i++) ok = encode(CFArrayGetValueAtIndex(v, i), body, depth + 1);
		if (ok) put(out, T_SEQ, CFDataGetBytePtr(body), CFDataGetLength(body));
	} else if (t == CFDictionaryGetTypeID()) {
		CFIndex n = CFDictionaryGetCount(v), have = 0;
		const void **keys = calloc(2 * n + 1, sizeof(*keys)), **values = keys + n;
		pair *p = calloc(n + 1, sizeof(*p));
		CFDictionaryGetKeysAndValues(v, keys, values);
		for (; ok && have < n; have++) {
			ok = CFGetTypeID(keys[have]) == CFStringGetTypeID() && encode_string(keys[have], &p[have].key, &p[have].len);
			p[have].value = values[have];
		}
		if (ok) qsort(p, n, sizeof(*p), pair_cmp);
		for (CFIndex i = 0; ok && i < n; i++) {
			CFMutableDataRef e = CFDataCreateMutable(NULL, 0);
			put(e, T_STR, p[i].key, p[i].len);
			if ((ok = encode(p[i].value, e, depth + 1))) put(body, T_SEQ, CFDataGetBytePtr(e), CFDataGetLength(e));
			CFRelease(e);
		}
		for (CFIndex i = 0; i < have; i++) free(p[i].key);
		free(p); free(keys);
		if (ok) put(out, T_DICT, CFDataGetBytePtr(body), CFDataGetLength(body));
	} else ok = false;
	CFRelease(body);
	return ok;
}
EXPORT CEError_t CESerializeCFDictionary(CERuntime_t rt, CFDictionaryRef dictionary_, CFDataRef *der) {
	(void)rt;
	if (!dictionary_ || !der || CFGetTypeID(dictionary_) != CFDictionaryGetTypeID()) return kCEInvalidArgument;
	CFMutableDataRef body = CFDataCreateMutable(NULL, 0), out = CFDataCreateMutable(NULL, 0);
	uint8_t one = 1;
	put(body, T_INT, &one, 1);
	bool ok = encode(dictionary_, body, 0);
	if (ok) put(out, T_TOP, CFDataGetBytePtr(body), CFDataGetLength(body));
	CFRelease(body);
	if (!ok) { CFRelease(out); return kCEMalformedEntitlements; }
	*der = out;
	return kCENoError;
}

// ---- the element list and XML
static bool elements(item it, CESerializedElement_t *e, size_t max, size_t *n, int depth) {
#define ADD(t, v, l) do { if (e) { if (*n >= max) return false; e[*n] = (CESerializedElement_t){ .type = (t), .data.value = (int64_t)(v), .length = (l) }; } (*n)++; } while (0)
	const uint8_t *at = it.p;
	item a, b, k;
	if (depth > 32) return false;
	switch (it.tag) {
	case T_BOOL: ADD(kCESerializedBool, *it.p != 0, 0); return true;
	case T_INT: ADD(kCESerializedInteger, integer(it), 0); return true;
	case T_STR: ADD(kCESerializedString, (intptr_t)it.p, it.end - it.p); return true;
	case T_DATA: ADD(kCESerializedData, (intptr_t)it.p, it.end - it.p); return true;
	case T_SEQ:
		ADD(kCESerializedArrayBegin, 0, 0);
		while (at < it.end && next(&at, it.end, &a)) if (!elements(a, e, max, n, depth + 1)) return false;
		ADD(kCESerializedArrayEnd, 0, 0);
		return true;
	case T_DICT:
		ADD(kCESerializedDictionaryBegin, 0, 0);
		while (at < it.end && next(&at, it.end, &a)) {
			const uint8_t *q = a.p;
			next(&q, a.end, &k); next(&q, a.end, &b);
			ADD(kCESerializedArrayBegin, 0, 0);
			ADD(kCESerializedKey, (intptr_t)k.p, k.end - k.p);
			if (!elements(b, e, max, n, depth + 1)) return false;
			ADD(kCESerializedArrayEnd, 0, 0);
		}
		ADD(kCESerializedDictionaryEnd, 0, 0);
		return true;
	}
	return false;
#undef ADD
}
EXPORT CEError_t CESizeDeserialization(CEQueryContext_t ctx, size_t *required) {
	item d;
	size_t n = 0;
	if (!required) return kCEInvalidArgument;
	if (!root(ctx, &d) || !elements(d, NULL, 0, &n, 0)) return kCEAPIMisuse;
	*required = n;
	return kCENoError;
}
EXPORT CEError_t CEDeserialize(CEQueryContext_t ctx, CESerializedElement_t *e, size_t length) {
	item d;
	size_t n = 0;
	if (!e) return kCEInvalidArgument;
	if (!root(ctx, &d) || !elements(d, e, length, &n, 0)) return kCEAPIMisuse;
	return kCENoError;
}

typedef struct { uint8_t *p, *end; size_t n; } out_t;
static void emit(out_t *o, const void *s, size_t l) {
	if (o->p && (size_t)(o->end - o->p) >= l) { memcpy(o->p, s, l); o->p += l; }
	o->n += l;
}
#define LIT(o, s) emit(o, s, sizeof(s) - 1)
static void text(out_t *o, const uint8_t *s, size_t l) {
	for (size_t i = 0; i < l; i++)
		if (s[i] == '&') LIT(o, "&amp;");
		else if (s[i] == '<') LIT(o, "&lt;");
		else if (s[i] == '>') LIT(o, "&gt;");
		else emit(o, s + i, 1);
}
static void base64(out_t *o, const uint8_t *s, size_t l) {
	static const char c[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	for (size_t i = 0; i < l; i += 3) {
		uint32_t v = s[i] << 16 | (i + 1 < l ? s[i + 1] << 8 : 0) | (i + 2 < l ? s[i + 2] : 0);
		char q[4] = { c[v >> 18], c[v >> 12 & 63], i + 1 < l ? c[v >> 6 & 63] : '=', i + 2 < l ? c[v & 63] : '=' };
		emit(o, q, 4);
	}
}
static CEError_t xml(const CESerializedElement_t *e, size_t count, out_t *o) {
	bool arrays[64] = { 0 }, pair_[64] = { 0 };
	int level = 0;
	char num[32];
	LIT(o, "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"https://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\">");
	for (size_t i = 0; i < count; i++) {
		const uint8_t *s = (const uint8_t *)(uintptr_t)e[i].data.value;
		switch (e[i].type) {
		case kCESerializedBool: if (e[i].data.value) LIT(o, "<true/>"); else LIT(o, "<false/>"); break;
		case kCESerializedInteger: LIT(o, "<integer>"); emit(o, num, snprintf(num, sizeof(num), "%lld", (long long)e[i].data.value)); LIT(o, "</integer>"); break;
		case kCESerializedString: LIT(o, "<string>"); text(o, s, e[i].length); LIT(o, "</string>"); break;
		case kCESerializedKey: LIT(o, "<key>"); text(o, s, e[i].length); LIT(o, "</key>"); break;
		case kCESerializedData: LIT(o, "<data>"); base64(o, s, e[i].length); LIT(o, "</data>"); break;
		case kCESerializedDictionaryBegin: LIT(o, "<dict>"); if (++level >= 64) return kCEMalformedEntitlements; arrays[level] = false; break;
		case kCESerializedDictionaryEnd: LIT(o, "</dict>"); if (--level < 0) return kCEMalformedEntitlements; break;
		case kCESerializedArrayBegin: {
			bool is_pair = level > 0 && !arrays[level] && !pair_[level];	// a dictionary's entries are arrays of key and value
			if (++level >= 64) return kCEMalformedEntitlements;
			pair_[level] = is_pair; arrays[level] = !is_pair;
			if (!is_pair) LIT(o, "<array>");
			break;
		}
		case kCESerializedArrayEnd:
			if (level <= 0) return kCEMalformedEntitlements;
			if (!pair_[level]) LIT(o, "</array>");
			pair_[level] = false; level--;
			break;
		default: return kCEMalformedEntitlements;
		}
	}
	LIT(o, "</plist>");
	return kCENoError;
}
EXPORT CEError_t CESizeXMLSerialization(CESerializedElement_t *e, size_t count, size_t *required) {
	out_t o = { 0 };
	if (!e || !required) return kCEInvalidArgument;
	CE_CHECK(xml(e, count, &o));
	*required = o.n + 1;	// the text is a C string
	return kCENoError;
}
EXPORT CEError_t CESerializeXML(const CERuntime_t rt, CESerializedElement_t *e, size_t count, uint8_t *start, uint8_t *end) {
	out_t o = { start, end, 0 };
	(void)rt;
	if (!e || !start || end < start) return kCEInvalidArgument;
	CE_CHECK(xml(e, count, &o));
	emit(&o, "", 1);
	return o.n <= (size_t)(end - start) ? kCENoError : kCEAllocationFailed;
}

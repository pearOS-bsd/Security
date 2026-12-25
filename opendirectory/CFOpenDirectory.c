/* SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Alexandru Balan
 *
 * CFOpenDirectory.framework of pearOS, for a root without the dyld cache: the ODSession / ODNode / ODQuery / ODRecord calls of the
 * C interface, speaking the protocol of macOS 26.7.2 to com.apple.system.opendirectoryd.api (Apple's opendirectoryd or ours).
 *   message   { node: uuid, request: binary plist { funcname, arguments }, reqtype: uint64 0, session: uuid, client_id: uint64 }
 *   answers   plain messages on the connection: { data: binary plist, error: uint64 (ODError), client_id, complete: bool }
 * The argument names are those of /System/Library/OpenDirectory/request-schema.plist of the Mac; the requests were recorded from
 * Apple's framework (docs development/AUTHD.md).  No Apple header: the CoreFoundation and XPC declarations needed are below.
 * Not here (no program of ours asks for them; a missing symbol is reported by dyld, nothing pretends to work): the Objective-C
 * classes of OpenDirectory.framework, run loop / dispatch queries, triggers, contexts, custom calls, proxy sessions.
 */
typedef const void *CFTypeRef, *CFAllocatorRef;
typedef const struct __CFString *CFStringRef;
typedef const struct __CFData *CFDataRef;
typedef const struct __CFArray *CFArrayRef;
typedef struct __CFArray *CFMutableArrayRef;
typedef const struct __CFDictionary *CFDictionaryRef;
typedef struct __CFDictionary *CFMutableDictionaryRef;
typedef const struct __CFNumber *CFNumberRef;
typedef const struct __CFBoolean *CFBooleanRef;
typedef struct __CFError *CFErrorRef;
typedef long CFIndex;
typedef unsigned long CFTypeID;
typedef unsigned char Boolean;
typedef unsigned long size_t;
#define CFSTR(s) ((CFStringRef)__builtin___CFStringMakeConstantString(s))
#define EXPORT __attribute__((visibility("default")))
#define UTF8 0x08000100u

extern CFDataRef CFDataCreate(CFAllocatorRef, const unsigned char *, CFIndex);
extern const unsigned char *CFDataGetBytePtr(CFDataRef);
extern CFIndex CFDataGetLength(CFDataRef);
extern CFTypeRef CFPropertyListCreateWithData(CFAllocatorRef, CFDataRef, unsigned long, CFIndex *, CFErrorRef *);
extern CFDataRef CFPropertyListCreateData(CFAllocatorRef, CFTypeRef, CFIndex, unsigned long, CFErrorRef *);
extern CFMutableDictionaryRef CFDictionaryCreateMutable(CFAllocatorRef, CFIndex, const void *, const void *);
extern CFDictionaryRef CFDictionaryCreate(CFAllocatorRef, const void **, const void **, CFIndex, const void *, const void *);
extern CFDictionaryRef CFDictionaryCreateCopy(CFAllocatorRef, CFDictionaryRef);
extern void CFDictionarySetValue(CFMutableDictionaryRef, const void *, const void *);
extern void CFDictionaryRemoveValue(CFMutableDictionaryRef, const void *);
extern const void *CFDictionaryGetValue(CFDictionaryRef, const void *);
extern CFIndex CFDictionaryGetCount(CFDictionaryRef);
extern void CFDictionaryGetKeysAndValues(CFDictionaryRef, const void **, const void **);
extern CFMutableArrayRef CFArrayCreateMutable(CFAllocatorRef, CFIndex, const void *);
extern CFArrayRef CFArrayCreate(CFAllocatorRef, const void **, CFIndex, const void *);
extern CFArrayRef CFArrayCreateCopy(CFAllocatorRef, CFArrayRef);
extern void CFArrayAppendValue(CFMutableArrayRef, const void *);
extern CFIndex CFArrayGetCount(CFArrayRef);
extern const void *CFArrayGetValueAtIndex(CFArrayRef, CFIndex);
extern CFNumberRef CFNumberCreate(CFAllocatorRef, CFIndex, const void *);
extern Boolean CFNumberGetValue(CFNumberRef, CFIndex, void *);
extern Boolean CFBooleanGetValue(CFBooleanRef);
extern Boolean CFEqual(CFTypeRef, CFTypeRef);
extern CFTypeRef CFRetain(CFTypeRef);
extern void CFRelease(CFTypeRef);
extern CFTypeID CFGetTypeID(CFTypeRef);
extern CFTypeID CFStringGetTypeID(void), CFArrayGetTypeID(void), CFDictionaryGetTypeID(void), CFNumberGetTypeID(void), CFBooleanGetTypeID(void);
extern CFErrorRef CFErrorCreate(CFAllocatorRef, CFStringRef, CFIndex, CFDictionaryRef);
extern const struct { CFIndex v; } kCFTypeDictionaryKeyCallBacks, kCFTypeDictionaryValueCallBacks, kCFTypeArrayCallBacks;

/* CFRuntime (CFRuntime.h of the open CoreFoundation; Apple's exports the same) */
typedef struct { CFIndex version; const char *className; void (*init)(CFTypeRef); CFTypeRef (*copy)(CFAllocatorRef, CFTypeRef); void (*finalize)(CFTypeRef);
	Boolean (*equal)(CFTypeRef, CFTypeRef); unsigned long (*hash)(CFTypeRef); CFStringRef (*formatting)(CFTypeRef, CFDictionaryRef); CFStringRef (*debug)(CFTypeRef);
	void (*reclaim)(CFTypeRef); unsigned int (*refcount)(long, CFTypeRef); } CFRuntimeClass;
typedef struct { unsigned long isa, info; } CFRuntimeBase;
extern CFTypeID _CFRuntimeRegisterClass(const CFRuntimeClass *);
extern CFTypeRef _CFRuntimeCreateInstance(CFAllocatorRef, CFTypeID, CFIndex, unsigned char *);

typedef void *xpc_object_t, *dispatch_queue_t, *dispatch_semaphore_t;
typedef long dispatch_once_t;
extern xpc_object_t xpc_connection_create_mach_service(const char *, dispatch_queue_t, unsigned long long);
extern void xpc_connection_set_event_handler(xpc_object_t, void (^)(xpc_object_t));
extern void xpc_connection_resume(xpc_object_t), xpc_connection_send_message(xpc_object_t, xpc_object_t);
extern xpc_object_t xpc_dictionary_create(const char *const *, const xpc_object_t *, size_t);
extern void xpc_dictionary_set_data(xpc_object_t, const char *, const void *, size_t), xpc_dictionary_set_uint64(xpc_object_t, const char *, unsigned long long);
extern void xpc_dictionary_set_uuid(xpc_object_t, const char *, const unsigned char *);
extern const void *xpc_dictionary_get_data(xpc_object_t, const char *, size_t *);
extern unsigned long long xpc_dictionary_get_uint64(xpc_object_t, const char *);
extern _Bool xpc_dictionary_get_bool(xpc_object_t, const char *);
extern xpc_object_t xpc_retain(xpc_object_t);
extern void xpc_release(xpc_object_t);
extern void *xpc_get_type(xpc_object_t);
extern const struct _xpc_type_s _xpc_type_dictionary;
extern dispatch_queue_t dispatch_queue_create(const char *, void *);
extern dispatch_semaphore_t dispatch_semaphore_create(long);
extern long dispatch_semaphore_signal(dispatch_semaphore_t), dispatch_semaphore_wait(dispatch_semaphore_t, unsigned long long);
extern unsigned long long dispatch_time(unsigned long long, long long);
extern void dispatch_release(void *), dispatch_once(dispatch_once_t *, void (^)(void));
extern int pthread_mutex_lock(void *), pthread_mutex_unlock(void *);

enum { E_SESSION_PROXY = 1100, E_NODE_NAME = 2000, E_NODE_TYPE = 2001, E_PARAM = 4100, E_DAEMON = 10002, E_TIMEOUT = 10003 };

/* ---- errors: domain, codes and texts of the framework ---- */

static const struct { int code; const char *text; } texts[] = {
	{ 1002, "Session can't be opened because daemon is not running." }, { 1100, "Proxy failed due to a communication error." },
	{ 2000, "Node name wasn't found." }, { 2001, "Unable to open node type requested." }, { 2100, "Connection failed to the directory server." },
	{ 3100, "An invalid search type was provided during the query." }, { 3101, "That type of search is not supported by the directory node." },
	{ 4000, "Unable to modify record because the directory node is read only." },
	{ 4001, "Operation was denied because the current credentials do not have the appropriate privileges." },
	{ 4100, "One of the parameters provided was invalid." }, { 4101, "An invalid record type was provided." },
	{ 4102, "Could not create the record because one already exists with the same name." },
	{ 4200, "An invalid attribute type was provided." }, { 4201, "The requested attribute could not be found." },
	{ 4203, "The requested attribute value could not be found." },
	{ 5000, "Credentials could not be verified, user name or password is invalid." },
	{ 5100, "Could not verify credentials because directory server does not support the requested authentication method." },
	{ 5101, "Authentication server refused operation because the current credentials are not authorized for the requested operation." },
	{ 5102, "Credential operation failed because an invalid parameter was provided." }, { 5103, "Authentication server failed to complete the requested operation." },
	{ 5300, "Credentials failed because authentication server could not find the account." }, { 5301, "Credential verification failed because account is disabled." },
	{ 5302, "Credential verification failed because account is expired." }, { 5303, "Credential verification failed because account is inactive." },
	{ 5304, "Credential verification failed because account is temporarily locked." }, { 5305, "Credential verification failed because account is locked." },
	{ 5400, "Credential verification failed because password has expired." }, { 5401, "Password change is required by authentication server." },
	{ 5402, "Password change failed because password does not meet minimum quality requirements." },
	{ 10000, "Operation is not supported by the directory node." }, { 10001, "The plug-in encountered an error processing request." },
	{ 10002, "The daemon encountered an error processing request." }, { 10003, "Authentication server timed out while attempting the requested operation." },
};

static CFErrorRef
make_error(CFIndex code, CFStringRef underlying)
{
	const char *t = "Unknown error code.";
	const void *k[3], *v[3];
	CFStringRef s;
	CFDictionaryRef info;
	CFErrorRef under = 0, e;
	unsigned i, n = 2;

	for (i = 0; i < sizeof(texts) / sizeof(texts[0]); i++) if (texts[i].code == code) t = texts[i].text;
	extern CFStringRef CFStringCreateWithCString(CFAllocatorRef, const char *, unsigned);
	s = CFStringCreateWithCString(0, t, UTF8);
	k[0] = CFSTR("NSLocalizedDescription"); v[0] = s;
	k[1] = CFSTR("NSLocalizedFailureReason"); v[1] = s;
	if (underlying) {
		const void *uk = CFSTR("NSDescription"), *uv = underlying;
		CFDictionaryRef ud = CFDictionaryCreate(0, &uk, &uv, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
		under = CFErrorCreate(0, CFSTR("com.apple.OpenDirectory"), code, ud);
		CFRelease(ud);
		k[2] = CFSTR("NSUnderlyingError"); v[2] = under; n = 3;
	}
	info = CFDictionaryCreate(0, k, v, n, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	e = CFErrorCreate(0, CFSTR("com.apple.OpenDirectory"), code, info);
	CFRelease(info); CFRelease(s);
	if (under) CFRelease(under);
	return e;
}
static void set_error(CFErrorRef *out, CFIndex code, CFStringRef underlying) { if (out) *out = code ? make_error(code, underlying) : 0; }

/* ---- the connection ---- */

struct msg { struct msg *next; xpc_object_t m; };
struct call { struct call *next; unsigned long long id; dispatch_semaphore_t sem; struct msg *head, **tail; int broken; };

static xpc_object_t conn;
static struct call *calls;
static unsigned long long last_id;
static struct { long sig; char opaque[56]; } lock = { 0x32AAABA7, { 0 } };	/* PTHREAD_MUTEX_INITIALIZER */

static void
incoming(xpc_object_t m)
{
	struct call *c;

	pthread_mutex_lock(&lock);
	if (xpc_get_type(m) == (void *)&_xpc_type_dictionary) {
		unsigned long long id = xpc_dictionary_get_uint64(m, "client_id");

		for (c = calls; c; c = c->next) if (c->id == id) {
			extern void *malloc(size_t);
			struct msg *q = malloc(sizeof(*q));
			if (!q) { c->broken = 1; } else { q->next = 0; q->m = xpc_retain(m); *c->tail = q; c->tail = &q->next; }
			dispatch_semaphore_signal(c->sem);
			break;
		}
	} else {	/* the connection failed: wake every waiter */
		for (c = calls; c; c = c->next) { c->broken = 1; dispatch_semaphore_signal(c->sem); }
	}
	pthread_mutex_unlock(&lock);
}

static void
connect_once(void)
{
	static dispatch_once_t once;

	dispatch_once(&once, ^{
		conn = xpc_connection_create_mach_service("com.apple.system.opendirectoryd.api", dispatch_queue_create("com.apple.OpenDirectory", 0), 2 /* privileged */);
		xpc_connection_set_event_handler(conn, ^(xpc_object_t m) { incoming(m); });
		xpc_connection_resume(conn);
	});
}

/* One request.  each() gets every answer's dictionary (may be 0) until the answer with "complete"; an answer with an error ends the call.
 * Returns the ODError (0 = success). */
static CFIndex
request(const unsigned char *node, const char *fn, CFDictionaryRef args, void (^each)(CFDictionaryRef), CFErrorRef *error)
{
	static const unsigned char nil_uuid[16];
	CFMutableDictionaryRef q = CFDictionaryCreateMutable(0, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	extern CFStringRef CFStringCreateWithCString(CFAllocatorRef, const char *, unsigned);
	CFStringRef name = CFStringCreateWithCString(0, fn, UTF8), underlying = 0;
	CFDataRef data;
	struct call c, **pp;
	xpc_object_t m;
	CFIndex code = 0, i, n;
	int done = 0;

	connect_once();
	if (args && (n = CFDictionaryGetCount(args)) != 0) {
		const void *k[16], *v[16];
		if (n <= 16) { CFDictionaryGetKeysAndValues(args, k, v); for (i = 0; i < n; i++) CFDictionarySetValue(q, k[i], v[i]); }
	}
	CFDictionarySetValue(q, CFSTR("funcname"), name);
	CFRelease(name);
	data = CFPropertyListCreateData(0, q, 200 /* binary */, 0, 0);
	CFRelease(q);
	if (!data) { set_error(error, E_PARAM, 0); return E_PARAM; }

	c.sem = dispatch_semaphore_create(0); c.head = 0; c.tail = &c.head; c.broken = 0;
	pthread_mutex_lock(&lock);
	c.id = ++last_id; c.next = calls; calls = &c;
	pthread_mutex_unlock(&lock);

	m = xpc_dictionary_create(0, 0, 0);
	xpc_dictionary_set_uuid(m, "node", node ? node : nil_uuid);
	xpc_dictionary_set_data(m, "request", CFDataGetBytePtr(data), (size_t)CFDataGetLength(data));
	xpc_dictionary_set_uint64(m, "reqtype", 0);
	xpc_dictionary_set_uuid(m, "session", nil_uuid);
	xpc_dictionary_set_uint64(m, "client_id", c.id);
	CFRelease(data);
	xpc_connection_send_message(conn, m);
	xpc_release(m);

	while (!done) {
		struct msg *q1;
		CFDictionaryRef d = 0;
		const void *p;
		size_t len = 0;

		if (dispatch_semaphore_wait(c.sem, dispatch_time(0, 120LL * 1000000000)) != 0) { code = E_TIMEOUT; break; }
		pthread_mutex_lock(&lock);
		if ((q1 = c.head) != 0 && (c.head = q1->next) == 0) c.tail = &c.head;
		pthread_mutex_unlock(&lock);
		if (!q1) { if (c.broken) { code = E_DAEMON; break; } continue; }
		if ((p = xpc_dictionary_get_data(q1->m, "data", &len)) != 0 && len) {
			CFDataRef raw = CFDataCreate(0, p, (CFIndex)len);
			d = CFPropertyListCreateWithData(0, raw, 0, 0, 0);
			CFRelease(raw);
			if (d && CFGetTypeID(d) != CFDictionaryGetTypeID()) { CFRelease(d); d = 0; }
		}
		code = (CFIndex)xpc_dictionary_get_uint64(q1->m, "error");
		done = xpc_dictionary_get_bool(q1->m, "complete") || code;
		if (code && d) {
			CFTypeRef u = CFDictionaryGetValue(d, CFSTR("error"));
			if (u && CFGetTypeID(u) == CFStringGetTypeID()) underlying = CFRetain(u);
		} else if (d && each) each(d);
		if (d) CFRelease(d);
		xpc_release(q1->m);
		{ extern void free(void *); free(q1); }
	}

	pthread_mutex_lock(&lock);
	for (pp = &calls; *pp; pp = &(*pp)->next) if (*pp == &c) { *pp = c.next; break; }
	pthread_mutex_unlock(&lock);
	while (c.head) { struct msg *q1 = c.head; c.head = q1->next; xpc_release(q1->m); { extern void free(void *); free(q1); } }
	dispatch_release(c.sem);
	set_error(error, code, underlying);
	if (underlying) CFRelease(underlying);
	return code;
}

/* one call with one answer: the value of `key` in it, retained (0 when absent or on error) */
static CFTypeRef
ask(const unsigned char *node, const char *fn, CFDictionaryRef args, CFStringRef key, CFErrorRef *error)
{
	__block CFTypeRef r = 0;

	if (error) *error = 0;
	request(node, fn, args, ^(CFDictionaryRef d) {
		CFTypeRef v = key ? CFDictionaryGetValue(d, key) : 0;
		if (v && !r) r = CFRetain(v);
	}, error);
	return r;
}
static _Bool
truth(CFTypeRef v)		/* takes the reference */
{
	_Bool r = v && CFGetTypeID(v) == CFBooleanGetTypeID() && CFBooleanGetValue(v);
	if (v) CFRelease(v);
	return r;
}

/* a call that does something: it succeeded when the answer carries no error.  "boolean" is not always there (the answer to a right
 * ODRecordVerifyPassword of the Mac has only "funcname"); when it is, it counts. */
static _Bool
did(const unsigned char *node, const char *fn, CFDictionaryRef args, CFErrorRef *error)
{
	__block _Bool no = 0;

	if (error) *error = 0;
	return request(node, fn, args, ^(CFDictionaryRef d) {
		CFTypeRef v = CFDictionaryGetValue(d, CFSTR("boolean"));
		if (v && CFGetTypeID(v) == CFBooleanGetTypeID() && !CFBooleanGetValue(v)) no = 1;
	}, error) == 0 && !no;
}

/* arguments: pairs of key and value, the key list ends with 0; a 0 value leaves its key out */
static CFMutableDictionaryRef
args_new(void)
{
	return CFDictionaryCreateMutable(0, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
}
static void arg(CFMutableDictionaryRef a, CFStringRef k, CFTypeRef v) { if (v) CFDictionarySetValue(a, k, v); }
static void arg_num(CFMutableDictionaryRef a, CFStringRef k, long long v) { CFNumberRef n = CFNumberCreate(0, 4 /* SInt64 */, &v); arg(a, k, n); CFRelease(n); }

/* ---- the objects ---- */

struct __ODSession { CFRuntimeBase base; };
struct __ODNode { CFRuntimeBase base; unsigned char uuid[16]; CFStringRef name; };
/* node: the node the record lives in (AppleMetaNodeLocation: a record found through /Search is asked for in /Local/Default).
 * wanted: the attributes that were asked for by name; a read of another one asks the daemon again, as the framework does. */
struct __ODRecord { CFRuntimeBase base; struct __ODNode *node; CFStringRef type, name; CFMutableDictionaryRef attrs; CFMutableArrayRef wanted; };
struct __ODQuery { CFRuntimeBase base; struct __ODNode *node; CFDictionaryRef args; };
typedef struct __ODSession *ODSessionRef;
typedef struct __ODNode *ODNodeRef;
typedef struct __ODRecord *ODRecordRef;
typedef struct __ODQuery *ODQueryRef;

static void
node_finalize(CFTypeRef o)
{
	struct __ODNode *n = (void *)o;

	request(n->uuid, "ODNodeRelease", 0, 0, 0);
	if (n->name) CFRelease(n->name);
}
static void record_finalize(CFTypeRef o) { struct __ODRecord *r = (void *)o; if (r->node) CFRelease(r->node); if (r->type) CFRelease(r->type); if (r->name) CFRelease(r->name); if (r->attrs) CFRelease(r->attrs); if (r->wanted) CFRelease(r->wanted); }
static void query_finalize(CFTypeRef o) { struct __ODQuery *q = (void *)o; if (q->node) CFRelease(q->node); if (q->args) CFRelease(q->args); }

static CFTypeID ids[4];
static const CFRuntimeClass classes[4] = { { 0, "ODSession" }, { 0, "ODNode", 0, 0, node_finalize }, { 0, "ODRecord", 0, 0, record_finalize }, { 0, "ODQuery", 0, 0, query_finalize } };
static CFTypeID
type_id(int i)
{
	static dispatch_once_t once;

	dispatch_once(&once, ^{ int j; for (j = 0; j < 4; j++) ids[j] = _CFRuntimeRegisterClass(&classes[j]); });
	return ids[i];
}
static void *
object_new(CFAllocatorRef alloc, int i, size_t size)
{
	return (void *)_CFRuntimeCreateInstance(alloc, type_id(i), (CFIndex)(size - sizeof(CFRuntimeBase)), 0);
}
EXPORT CFTypeID ODSessionGetTypeID(void) { return type_id(0); }
EXPORT CFTypeID ODNodeGetTypeID(void) { return type_id(1); }
EXPORT CFTypeID ODRecordGetTypeID(void) { return type_id(2); }
EXPORT CFTypeID ODQueryGetTypeID(void) { return type_id(3); }

/* ---- session ---- */

EXPORT ODSessionRef
ODSessionCreate(CFAllocatorRef alloc, CFDictionaryRef options, CFErrorRef *error)
{
	if (error) *error = 0;
	if (options && CFDictionaryGetCount(options)) { set_error(error, E_SESSION_PROXY, 0); return 0; }	/* proxy sessions: not done */
	return object_new(alloc, 0, sizeof(struct __ODSession));
}
EXPORT CFArrayRef ODSessionCopyNodeNames(CFAllocatorRef alloc, ODSessionRef s, CFErrorRef *error) { return ask(0, "ODSessionCopyNodeNames", 0, CFSTR("array"), error); }

/* ---- node ---- */

EXPORT ODNodeRef
ODNodeCreateWithName(CFAllocatorRef alloc, ODSessionRef session, CFStringRef name, CFErrorRef *error)
{
	CFMutableDictionaryRef a = args_new();
	CFDataRef id;
	struct __ODNode *n = 0;

	arg(a, CFSTR("node name"), name);
	id = ask(0, "ODNodeCreateWithNameAndOptions", a, CFSTR("node"), error);
	CFRelease(a);
	if (id && CFDataGetLength(id) == 16 && (n = object_new(alloc, 1, sizeof(*n))) != 0) {
		int i;
		for (i = 0; i < 16; i++) n->uuid[i] = CFDataGetBytePtr(id)[i];
		n->name = CFRetain(name);
	}
	if (id) CFRelease(id);
	return n;
}
EXPORT ODNodeRef
ODNodeCreateWithNodeType(CFAllocatorRef alloc, ODSessionRef session, unsigned int type, CFErrorRef *error)
{
	CFStringRef name = type == 0x2200 ? CFSTR("/Local/Default") : type == 0x2201 || type == 0x2205 ? CFSTR("/Search") :
	    type == 0x2204 ? CFSTR("/Contacts") : type == 0x2202 ? CFSTR("/Configure") : 0;

	if (!name) { set_error(error, E_NODE_TYPE, 0); return 0; }
	return ODNodeCreateWithName(alloc, session, name, error);
}
EXPORT CFStringRef ODNodeGetName(ODNodeRef n) { return n ? n->name : 0; }
EXPORT CFArrayRef ODNodeCopySubnodeNames(ODNodeRef n, CFErrorRef *error) { return ask(n->uuid, "ODNodeCopySubnodeNames", 0, CFSTR("array"), error); }
EXPORT CFArrayRef ODNodeCopyUnreachableSubnodeNames(ODNodeRef n, CFErrorRef *error) { return ask(n->uuid, "ODNodeCopyUnreachableSubnodeNames", 0, CFSTR("array"), error); }
EXPORT CFDictionaryRef
ODNodeCopyDetails(ODNodeRef n, CFArrayRef keys, CFErrorRef *error)
{
	CFMutableDictionaryRef a = args_new();
	CFTypeRef r;

	arg(a, CFSTR("keys"), keys);
	r = ask(n->uuid, "ODNodeCopyDetails", a, CFSTR("dictionary"), error);
	CFRelease(a);
	return r;
}
EXPORT CFDictionaryRef ODNodeCopyPolicies(ODNodeRef n, CFErrorRef *error) { return ask(n->uuid, "ODNodeCopyPolicies", 0, CFSTR("policies"), error); }
EXPORT CFDictionaryRef ODNodeCopyAccountPolicies(ODNodeRef n, CFErrorRef *error) { return ask(n->uuid, "ODNodeCopyAccountPolicies", 0, CFSTR("policies"), error); }
EXPORT _Bool
ODNodeSetAccountPolicies(ODNodeRef n, CFDictionaryRef policies, CFErrorRef *error)
{
	CFMutableDictionaryRef a = args_new();
	_Bool r;

	arg(a, CFSTR("policies"), policies);
	r = did(n->uuid, "ODNodeSetAccountPolicies", a, error);
	CFRelease(a);
	return r;
}
EXPORT _Bool
ODNodeSetPolicies(ODNodeRef n, CFDictionaryRef policies, CFErrorRef *error)
{
	CFMutableDictionaryRef a = args_new();
	_Bool r;

	arg(a, CFSTR("policies"), policies);
	r = did(n->uuid, "ODNodeSetPolicies", a, error);
	CFRelease(a);
	return r;
}
EXPORT _Bool
ODNodeSetCredentials(ODNodeRef n, CFStringRef type, CFStringRef name, CFStringRef password, CFErrorRef *error)
{
	CFMutableDictionaryRef a = args_new();
	_Bool r;

	arg(a, CFSTR("recordtype"), type ? type : CFSTR("dsRecTypeStandard:Users"));
	arg(a, CFSTR("recordname"), name); arg(a, CFSTR("password"), password);
	r = did(n->uuid, "ODNodeSetCredentials", a, error);
	CFRelease(a);
	return r;
}

/* ---- records ---- */

/* a string, an array or 0, as an array (retained) */
static CFArrayRef
as_array(CFTypeRef v)
{
	const void *one = v;

	if (!v) return 0;
	if (CFGetTypeID(v) == CFArrayGetTypeID()) return CFArrayCreateCopy(0, v);
	return CFArrayCreate(0, &one, 1, &kCFTypeArrayCallBacks);
}
static int
array_has(CFArrayRef a, CFTypeRef v)
{
	CFIndex i;

	for (i = 0; i < CFArrayGetCount(a); i++) if (CFEqual(CFArrayGetValueAtIndex(a, i), v)) return 1;
	return 0;
}
/* the attributes asked, with those the framework always adds (retained) */
static CFArrayRef
return_attributes(CFTypeRef asked, int for_query)
{
	CFArrayRef a = as_array(asked);
	CFMutableArrayRef r;
	CFStringRef add[5] = { CFSTR("dsAttrTypeStandard:RecordType"), CFSTR("dsAttrTypeStandard:RecordName"), CFSTR("dsAttrTypeStandard:GeneratedUID"),
	    CFSTR("dsAttrTypeStandard:AppleMetaNodeLocation"), CFSTR("dsAttrTypeStandard:AppleMetaRecordName") };
	CFIndex i;

	if (!a) return 0;
	r = CFArrayCreateMutable(0, 0, &kCFTypeArrayCallBacks);
	for (i = 0; i < CFArrayGetCount(a); i++) CFArrayAppendValue(r, CFArrayGetValueAtIndex(a, i));
	for (i = 0; i < (for_query ? 5 : 4); i++) if (!array_has(r, add[i])) CFArrayAppendValue(r, add[i]);
	CFRelease(a);
	return r;
}
static CFStringRef
first_string(CFDictionaryRef d, CFStringRef key)
{
	CFArrayRef a = CFDictionaryGetValue(d, key);

	if (!a || CFGetTypeID(a) != CFArrayGetTypeID() || !CFArrayGetCount(a)) return 0;
	return CFArrayGetValueAtIndex(a, 0);
}
static void
replace(struct __ODRecord *r, CFDictionaryRef d)
{
	CFIndex i, n = CFDictionaryGetCount(d);
	extern void *malloc(size_t);
	extern void free(void *);
	const void **k = malloc(2 * (size_t)n * sizeof(*k));
	CFMutableDictionaryRef new = args_new();

	if (k) {
		CFDictionaryGetKeysAndValues(d, k, k + n);
		for (i = 0; i < n; i++) CFDictionarySetValue(new, k[i], k[n + i]);
		free(k);
	}
	CFRelease(r->attrs);
	r->attrs = new;
}
static void
want(struct __ODRecord *r, CFTypeRef asked)
{
	CFArrayRef a = as_array(asked);
	CFIndex i;

	if (!a) return;
	for (i = 0; i < CFArrayGetCount(a); i++)
		if (!array_has(r->wanted, CFArrayGetValueAtIndex(a, i))) CFArrayAppendValue(r->wanted, CFArrayGetValueAtIndex(a, i));
	CFRelease(a);
}
static struct __ODRecord *
record_new(CFAllocatorRef alloc, struct __ODNode *node, CFDictionaryRef result, CFStringRef type, CFTypeRef asked)
{
	struct __ODRecord *r = object_new(alloc, 2, sizeof(*r));
	CFStringRef t = first_string(result, CFSTR("dsAttrTypeStandard:RecordType")), n = first_string(result, CFSTR("dsAttrTypeStandard:RecordName"));
	CFStringRef where = first_string(result, CFSTR("dsAttrTypeStandard:AppleMetaNodeLocation"));
	struct __ODNode *own = 0;

	if (!r) return 0;
	if (where && node->name && !CFEqual(where, node->name)) own = ODNodeCreateWithName(0, 0, where, 0);
	r->node = own ? own : (void *)CFRetain(node);
	if (!t) t = type;
	r->type = t ? CFRetain(t) : 0;
	r->name = n ? CFRetain(n) : 0;
	r->attrs = args_new();
	r->wanted = CFArrayCreateMutable(0, 0, &kCFTypeArrayCallBacks);
	want(r, asked);
	replace(r, result);
	return r;
}
/* one record query: calls found() for every result */
static CFIndex
query(struct __ODNode *node, CFDictionaryRef args, void (^found)(CFDictionaryRef), CFErrorRef *error)
{
	return request(node->uuid, "ODQueryCreateWithNode", args, ^(CFDictionaryRef d) {
		CFDictionaryRef res = CFDictionaryGetValue(d, CFSTR("result"));
		if (res && CFGetTypeID(res) == CFDictionaryGetTypeID()) found(res);
	}, error);
}
/* the arguments of ODQueryCreateWithNode (retained) */
static CFMutableDictionaryRef
query_args(CFTypeRef types, CFStringRef attribute, unsigned int match, CFTypeRef values, CFArrayRef returns, long long max)
{
	CFMutableDictionaryRef a = args_new();
	CFArrayRef t = as_array(types), v = as_array(values);

	arg(a, CFSTR("recordlist"), t); arg(a, CFSTR("attribute"), attribute); arg(a, CFSTR("querylist"), v); arg(a, CFSTR("returnattribs"), returns);
	arg_num(a, CFSTR("matchtype"), match); arg_num(a, CFSTR("maxresults"), max);
	if (t) CFRelease(t);
	if (v) CFRelease(v);
	return a;
}

EXPORT ODRecordRef
ODNodeCopyRecord(ODNodeRef node, CFStringRef type, CFStringRef name, CFTypeRef attributes, CFErrorRef *error)
{
	CFArrayRef ret = return_attributes(attributes, 0);
	CFMutableDictionaryRef a;
	__block struct __ODRecord *r = 0;

	if (error) *error = 0;
	if (!node || !type || !name) { set_error(error, E_PARAM, 0); if (ret) CFRelease(ret); return 0; }
	a = query_args(type, CFSTR("dsAttrTypeStandard:RecordName"), 0x2001, name, ret, 1);
	query(node, a, ^(CFDictionaryRef res) { if (!r) r = record_new(0, node, res, type, ret); }, error);
	CFRelease(a);
	if (ret) CFRelease(ret);
	return r;
}

EXPORT CFStringRef ODRecordGetRecordType(ODRecordRef r) { return r ? r->type : 0; }
EXPORT CFStringRef ODRecordGetRecordName(ODRecordRef r) { return r ? r->name : 0; }

/* ask for `attribute` too (by GeneratedUID, as the framework); the answer replaces what the record holds */
static void
fetch(struct __ODRecord *r, CFStringRef attribute, CFErrorRef *error)
{
	CFStringRef uid = first_string(r->attrs, CFSTR("dsAttrTypeStandard:GeneratedUID")), by;
	CFArrayRef ret;
	CFMutableDictionaryRef a;
	__block int found = 0;

	want(r, attribute);
	ret = return_attributes(r->wanted, 0);
	by = uid ? CFSTR("dsAttrTypeStandard:GeneratedUID") : CFSTR("dsAttrTypeStandard:RecordName");
	a = query_args(r->type, by, 0x2001, uid ? uid : r->name, ret, 1);
	query(r->node, a, ^(CFDictionaryRef res) { if (!found++) replace(r, res); }, error);
	CFRelease(a);
	CFRelease(ret);
}
/* whether what the record holds answers for the attribute */
static int
has_answer(struct __ODRecord *r, CFStringRef attribute)
{
	extern Boolean CFStringHasPrefix(CFStringRef, CFStringRef);

	if (array_has(r->wanted, attribute) || array_has(r->wanted, CFSTR("dsAttributesAll"))) return 1;
	return array_has(r->wanted, CFSTR("dsAttributesStandardAll")) && CFStringHasPrefix(attribute, CFSTR("dsAttrTypeStandard:"));
}
EXPORT CFArrayRef
ODRecordCopyValues(ODRecordRef r, CFStringRef attribute, CFErrorRef *error)
{
	CFArrayRef v;

	if (error) *error = 0;
	if (!r || !attribute) { set_error(error, E_PARAM, 0); return 0; }
	if (!has_answer(r, attribute)) fetch(r, attribute, error);
	v = CFDictionaryGetValue(r->attrs, attribute);
	return v ? CFArrayCreateCopy(0, v) : 0;
}
EXPORT CFDictionaryRef
ODRecordCopyDetails(ODRecordRef r, CFArrayRef attributes, CFErrorRef *error)
{
	CFMutableDictionaryRef d;
	CFIndex i;

	if (error) *error = 0;
	if (!r) { set_error(error, E_PARAM, 0); return 0; }
	if (!attributes) return CFDictionaryCreateCopy(0, r->attrs);
	d = args_new();
	for (i = 0; i < CFArrayGetCount(attributes); i++) {
		CFStringRef k = CFArrayGetValueAtIndex(attributes, i);
		CFArrayRef v = ODRecordCopyValues(r, k, 0);
		if (v) { CFDictionarySetValue(d, k, v); CFRelease(v); }
	}
	return d;
}

/* the arguments that name a record (retained) */
static CFMutableDictionaryRef
record_args(struct __ODRecord *r)
{
	CFMutableDictionaryRef a = args_new();

	arg(a, CFSTR("recordtype"), r->type); arg(a, CFSTR("recordname"), r->name);
	return a;
}
/* a record call that answers `key`; k1/v1, k2/v2 are further arguments (0: none).  Releases nothing of the caller. */
static CFTypeRef
record_ask(struct __ODRecord *r, const char *fn, CFStringRef k1, CFTypeRef v1, CFStringRef k2, CFTypeRef v2, CFStringRef key, CFErrorRef *error)
{
	CFMutableDictionaryRef a;
	CFTypeRef x;

	if (error) *error = 0;
	if (!r) { set_error(error, E_PARAM, 0); return 0; }
	a = record_args(r);
	if (k1) arg(a, k1, v1);
	if (k2) arg(a, k2, v2);
	x = ask(r->node->uuid, fn, a, key, error);
	CFRelease(a);
	return x;
}

static _Bool
record_did(struct __ODRecord *r, const char *fn, CFStringRef k1, CFTypeRef v1, CFStringRef k2, CFTypeRef v2, CFErrorRef *error)
{
	CFMutableDictionaryRef a;
	_Bool x;

	if (error) *error = 0;
	if (!r) { set_error(error, E_PARAM, 0); return 0; }
	a = record_args(r);
	if (k1) arg(a, k1, v1);
	if (k2) arg(a, k2, v2);
	x = did(r->node->uuid, fn, a, error);
	CFRelease(a);
	return x;
}

EXPORT _Bool ODRecordVerifyPassword(ODRecordRef r, CFStringRef password, CFErrorRef *error)
{ return record_did(r, "ODRecordVerifyPassword", CFSTR("password"), password, 0, 0, error); }
EXPORT _Bool ODRecordAuthenticationAllowed(ODRecordRef r, CFErrorRef *error)
{ return truth(record_ask(r, "ODRecordAuthenticationAllowed", 0, 0, 0, 0, CFSTR("boolean"), error)); }
EXPORT _Bool
ODRecordChangePassword(ODRecordRef r, CFStringRef old, CFStringRef new, CFErrorRef *error)
{
	const void *lang = CFSTR("en-US");
	CFArrayRef l = CFArrayCreate(0, &lang, 1, &kCFTypeArrayCallBacks);
	CFMutableDictionaryRef a;
	_Bool x;

	if (error) *error = 0;
	if (!r || !new) { set_error(error, E_PARAM, 0); CFRelease(l); return 0; }
	a = record_args(r);
	arg(a, CFSTR("oldpassword"), old); arg(a, CFSTR("newpassword"), new); arg(a, CFSTR("language"), l);
	x = did(r->node->uuid, "ODRecordChangePassword", a, error);
	CFRelease(a); CFRelease(l);
	return x;
}
/* the credentials for later changes: kept by the node in the daemon */
EXPORT _Bool
ODRecordSetNodeCredentials(ODRecordRef r, CFStringRef name, CFStringRef password, CFErrorRef *error)
{
	if (!r) { set_error(error, E_PARAM, 0); return 0; }
	return ODNodeSetCredentials(r->node, CFSTR("dsRecTypeStandard:Users"), name, password, error);
}
/* the bootstrap token of MDM: there is none without APFS secure tokens */
EXPORT _Bool ODRecordSetNodeCredentialsWithBootstrapToken(ODRecordRef r, CFStringRef token, CFErrorRef *error) { set_error(error, 5100, 0); return 0; }

static void
changed(struct __ODRecord *r, CFStringRef attribute)		/* the next read asks the daemon again */
{
	CFIndex i;
	CFMutableArrayRef w = CFArrayCreateMutable(0, 0, &kCFTypeArrayCallBacks);

	for (i = 0; i < CFArrayGetCount(r->wanted); i++) {
		CFTypeRef v = CFArrayGetValueAtIndex(r->wanted, i);
		if (!CFEqual(v, attribute) && !CFEqual(v, CFSTR("dsAttributesAll")) && !CFEqual(v, CFSTR("dsAttributesStandardAll"))) CFArrayAppendValue(w, v);
	}
	CFRelease(r->wanted);
	r->wanted = w;
	CFDictionaryRemoveValue(r->attrs, attribute);
}
EXPORT _Bool
ODRecordSetValue(ODRecordRef r, CFStringRef attribute, CFTypeRef values, CFErrorRef *error)
{
	CFArrayRef v = as_array(values);
	_Bool x = record_did(r, "ODRecordSetValue", CFSTR("attribute"), attribute, CFSTR("values"), v, error);

	if (v) CFRelease(v);
	if (x) changed(r, attribute);
	return x;
}
EXPORT _Bool
ODRecordAddValue(ODRecordRef r, CFStringRef attribute, CFTypeRef value, CFErrorRef *error)
{
	_Bool x = record_did(r, "ODRecordAddValue", CFSTR("attribute"), attribute, CFSTR("value"), value, error);

	if (x) changed(r, attribute);
	return x;
}
EXPORT _Bool
ODRecordRemoveValue(ODRecordRef r, CFStringRef attribute, CFTypeRef value, CFErrorRef *error)
{
	_Bool x = record_did(r, "ODRecordRemoveValue", CFSTR("attribute"), attribute, CFSTR("value"), value, error);

	if (x) changed(r, attribute);
	return x;
}
EXPORT _Bool ODRecordDelete(ODRecordRef r, CFErrorRef *error) { return record_did(r, "ODRecordDelete", 0, 0, 0, 0, error); }

EXPORT ODRecordRef
ODNodeCreateRecord(ODNodeRef n, CFStringRef type, CFStringRef name, CFDictionaryRef attributes, CFErrorRef *error)
{
	CFMutableDictionaryRef a = args_new(), res = args_new();
	struct __ODRecord *r = 0;
	CFArrayRef names = as_array(name);
	CFErrorRef e = 0;

	arg(a, CFSTR("recordtype"), type); arg(a, CFSTR("recordname"), name); arg(a, CFSTR("attributes"), attributes);
	request(n->uuid, "ODNodeCreateRecord", a, ^(CFDictionaryRef d) {
		CFDictionaryRef at = CFDictionaryGetValue(d, CFSTR("attributes"));
		if (at && CFGetTypeID(at) == CFDictionaryGetTypeID()) {
			CFArrayRef v = CFDictionaryGetValue(at, CFSTR("dsAttrTypeStandard:GeneratedUID"));
			if (v) CFDictionarySetValue(res, CFSTR("dsAttrTypeStandard:GeneratedUID"), v);
		}
	}, &e);
	if (!e) { CFDictionarySetValue(res, CFSTR("dsAttrTypeStandard:RecordName"), names); r = record_new(0, n, res, type, 0); }
	if (error) *error = e; else if (e) CFRelease(e);
	CFRelease(a); CFRelease(res); CFRelease(names);
	return r;
}

/* ---- membership ---- */

static _Bool
member_change(struct __ODRecord *group, struct __ODRecord *member, int add, CFErrorRef *error)
{
	CFArrayRef uid;
	CFStringRef name;
	_Bool x;

	if (error) *error = 0;
	if (!group || !member || !(name = member->name)) { set_error(error, E_PARAM, 0); return 0; }
	x = add ? ODRecordAddValue(group, CFSTR("dsAttrTypeStandard:GroupMembership"), name, error)
		: ODRecordRemoveValue(group, CFSTR("dsAttrTypeStandard:GroupMembership"), name, error);
	if (x && (uid = ODRecordCopyValues(member, CFSTR("dsAttrTypeStandard:GeneratedUID"), 0)) != 0) {
		if (CFArrayGetCount(uid))
			x = add ? ODRecordAddValue(group, CFSTR("dsAttrTypeStandard:GroupMembers"), CFArrayGetValueAtIndex(uid, 0), error)
				: ODRecordRemoveValue(group, CFSTR("dsAttrTypeStandard:GroupMembers"), CFArrayGetValueAtIndex(uid, 0), error);
		CFRelease(uid);
	}
	return x;
}
EXPORT _Bool ODRecordAddMember(ODRecordRef group, ODRecordRef member, CFErrorRef *error) { return member_change(group, member, 1, error); }
EXPORT _Bool ODRecordRemoveMember(ODRecordRef group, ODRecordRef member, CFErrorRef *error) { return member_change(group, member, 0, error); }

/* ---- policies and expiry ---- */

EXPORT CFDictionaryRef ODRecordCopyPolicies(ODRecordRef r, CFErrorRef *error) { return record_ask(r, "ODRecordCopyPolicies", 0, 0, 0, 0, CFSTR("policies"), error); }
EXPORT CFDictionaryRef ODRecordCopyEffectivePolicies(ODRecordRef r, CFErrorRef *error) { return record_ask(r, "ODRecordCopyEffectivePolicies", 0, 0, 0, 0, CFSTR("policies"), error); }
EXPORT CFDictionaryRef ODRecordCopyAccountPolicies(ODRecordRef r, CFErrorRef *error) { return record_ask(r, "ODRecordCopyAccountPolicies", 0, 0, 0, 0, CFSTR("policies"), error); }
EXPORT CFDictionaryRef ODRecordCopyPasswordPolicy(CFAllocatorRef al, ODRecordRef r, CFErrorRef *error) { return record_ask(r, "ODRecordCopyPasswordPolicy", 0, 0, 0, 0, CFSTR("dictionary"), error); }
EXPORT _Bool ODRecordSetPolicies(ODRecordRef r, CFDictionaryRef p, CFErrorRef *error)
{ return record_did(r, "ODRecordSetPolicies", CFSTR("policies"), p, 0, 0, error); }
EXPORT _Bool ODRecordSetAccountPolicies(ODRecordRef r, CFDictionaryRef p, CFErrorRef *error)
{ return record_did(r, "ODRecordSetAccountPolicies", CFSTR("policies"), p, 0, 0, error); }

static long long
number(CFTypeRef v, long long def)		/* takes the reference */
{
	long long x = def;

	if (v && CFGetTypeID(v) == CFNumberGetTypeID()) CFNumberGetValue(v, 4, &x);
	if (v) CFRelease(v);
	return x;
}
EXPORT long long ODRecordSecondsUntilPasswordExpires(ODRecordRef r)
{ return number(record_ask(r, "ODRecordSecondsUntilPasswordExpires", 0, 0, 0, 0, CFSTR("expires_in"), 0), -1); }
EXPORT long long ODRecordSecondsUntilAuthenticationsExpire(ODRecordRef r)
{ return number(record_ask(r, "ODRecordSecondsUntilAuthenticationsExpire", 0, 0, 0, 0, CFSTR("expires_in"), 0), -1); }
static _Bool
will_expire(struct __ODRecord *r, const char *fn, unsigned long long within)
{
	long long w = (long long)within;
	CFNumberRef n = CFNumberCreate(0, 4, &w);
	_Bool x = truth(record_ask(r, fn, CFSTR("expires_in"), n, 0, 0, CFSTR("boolean"), 0));

	CFRelease(n);
	return x;
}
EXPORT _Bool ODRecordWillPasswordExpire(ODRecordRef r, unsigned long long within) { return will_expire(r, "ODRecordWillPasswordExpire", within); }
EXPORT _Bool ODRecordWillAuthenticationsExpire(ODRecordRef r, unsigned long long within) { return will_expire(r, "ODRecordWillAuthenticationsExpire", within); }

/* ---- queries ---- */

EXPORT ODQueryRef
ODQueryCreateWithNode(CFAllocatorRef alloc, ODNodeRef node, CFTypeRef types, CFStringRef attribute, unsigned int match, CFTypeRef values, CFTypeRef returns, CFIndex max, CFErrorRef *error)
{
	struct __ODQuery *q;
	CFArrayRef ret;

	if (error) *error = 0;
	if (!node || !(q = object_new(alloc, 3, sizeof(*q)))) { set_error(error, E_PARAM, 0); return 0; }
	ret = return_attributes(returns, 1);
	q->node = (void *)CFRetain(node);
	q->args = query_args(types, attribute, match, values, ret, max);
	if (ret) CFRelease(ret);
	return q;
}
EXPORT CFArrayRef
ODQueryCopyResults(ODQueryRef q, _Bool partial, CFErrorRef *error)
{
	CFMutableArrayRef a;
	CFErrorRef e = 0;

	if (error) *error = 0;
	if (!q) { set_error(error, E_PARAM, 0); return 0; }
	a = CFArrayCreateMutable(0, 0, &kCFTypeArrayCallBacks);
	query(q->node, q->args, ^(CFDictionaryRef res) {
		struct __ODRecord *r = record_new(0, q->node, res, 0, CFDictionaryGetValue(q->args, CFSTR("returnattribs")));
		if (r) { CFArrayAppendValue(a, r); CFRelease(r); }
	}, &e);
	if (e && !(partial && CFArrayGetCount(a))) { CFRelease(a); a = 0; }
	if (error) *error = e; else if (e) CFRelease(e);
	return a;
}

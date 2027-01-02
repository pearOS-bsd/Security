/* SPDX-License-Identifier: BSD-2-Clause
 * The rest of the C interface (queries with results on a run loop or a queue, extended authentication, policies, membership,
 * triggers, ...).  Behaviour and request shapes from CFOpenDirectory of macOS 26.7.2 (decompiled; requests recorded with
 * tests/odwire.c).  Included by CFOpenDirectory.m. */

/* ---- a node's calls ---- */

static _Bool
node_did(ODNode *n, const char *fn, CFStringRef k1, CFTypeRef v1, CFStringRef k2, CFTypeRef v2, CFErrorRef *error)
{
	CFMutableDictionaryRef a;
	_Bool x;

	if (error) *error = 0;
	if (!n) { set_error(error, E_PARAM, 0); return 0; }
	a = args_new();
	if (k1) arg(a, k1, v1);
	if (k2) arg(a, k2, v2);
	x = did(n->uuid, fn, a, error);
	CFRelease(a);
	return x;
}
static CFTypeRef
node_ask(ODNode *n, const char *fn, CFStringRef k1, CFTypeRef v1, CFStringRef key, CFErrorRef *error)
{
	CFMutableDictionaryRef a;
	CFTypeRef x;

	if (error) *error = 0;
	if (!n) { set_error(error, E_PARAM, 0); return 0; }
	a = args_new();
	if (k1) arg(a, k1, v1);
	x = ask(n->uuid, fn, a, key, error);
	CFRelease(a);
	return x;
}

EXPORT ODNodeRef
ODNodeCreateWithNameAndOptions(CFAllocatorRef alloc, ODSessionRef session, CFStringRef name, CFDictionaryRef options, CFErrorRef *error)
{
	CFMutableDictionaryRef a;
	CFDataRef id;
	ODNode *n = 0;
	int i;

	if (!options || !CFDictionaryGetCount(options)) return ODNodeCreateWithName(alloc, session, name, error);
	a = args_new();
	arg(a, CFSTR("node name"), name); arg(a, CFSTR("options"), options);
	id = ask(0, "ODNodeCreateWithNameAndOptions", a, CFSTR("node"), error);
	CFRelease(a);
	if (id && CFDataGetLength(id) == 16) {
		n = [[ODNode alloc] init];
		for (i = 0; i < 16; i++) n->uuid[i] = CFDataGetBytePtr(id)[i];
		n->name = CFRetain(name);
		n->session = [session retain];
	}
	if (id) CFRelease(id);
	return n;
}
EXPORT ODNodeRef
ODNodeCreateCopy(CFAllocatorRef alloc, ODNodeRef n, CFErrorRef *error)
{
	if (!n) { set_error(error, E_PARAM, 0); return 0; }
	return ODNodeCreateWithName(alloc, n->session, n->name, error);
}
EXPORT ODSessionRef ODNodeCopySession(ODNodeRef n) { return n ? [n->session retain] : 0; }
EXPORT CFArrayRef ODNodeCopySupportedRecordTypes(ODNodeRef n, CFErrorRef *error) { return node_ask(n, "ODNodeCopySupportedRecordTypes", 0, 0, CFSTR("array"), error); }
EXPORT CFArrayRef ODNodeCopySupportedAttributes(ODNodeRef n, CFStringRef type, CFErrorRef *error)
{ return node_ask(n, "ODNodeCopySupportedAttributes", CFSTR("recordtype"), type, CFSTR("array"), error); }
EXPORT CFDictionaryRef ODNodeCopySupportedPolicies(ODNodeRef n, CFErrorRef *error) { return node_ask(n, "ODNodeCopySupportedPolicies", 0, 0, CFSTR("policies"), error); }
EXPORT CFDataRef
ODNodeCustomCall(ODNodeRef n, CFIndex code, CFDataRef data, CFErrorRef *error)
{
	CFMutableDictionaryRef a;
	CFTypeRef x;

	if (error) *error = 0;
	if (!n) { set_error(error, E_PARAM, 0); return 0; }
	a = args_new();
	arg_num(a, CFSTR("customcode"), code); arg(a, CFSTR("customdata"), data);
	x = ask(n->uuid, "ODNodeCustomCall", a, CFSTR("data"), error);
	CFRelease(a);
	return x;
}
EXPORT CFTypeRef
ODNodeCustomFunction(ODNodeRef n, CFStringRef function, CFTypeRef payload, CFErrorRef *error)
{
	CFMutableDictionaryRef a;
	CFTypeRef x;

	if (error) *error = 0;
	if (!n) { set_error(error, E_PARAM, 0); return 0; }
	a = args_new();
	arg(a, CFSTR("function"), function); arg(a, CFSTR("payload"), payload);
	x = ask(n->uuid, "ODNodeCustomFunction", a, CFSTR("response"), error);
	CFRelease(a);
	return x;
}
EXPORT _Bool ODNodeSetPolicy(ODNodeRef n, CFStringRef policy, CFTypeRef value, CFErrorRef *error)
{
	const void *k = policy, *v = value;
	CFDictionaryRef d;
	_Bool r;

	if (!policy || !value) { set_error(error, E_PARAM, 0); return 0; }
	d = CFDictionaryCreate(0, &k, &v, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	r = ODNodeSetPolicies(n, d, error);
	CFRelease(d);
	return r;
}
EXPORT _Bool ODNodeRemovePolicy(ODNodeRef n, CFStringRef policy, CFErrorRef *error) { return node_did(n, "ODNodeRemovePolicy", CFSTR("policy"), policy, 0, 0, error); }
EXPORT _Bool ODNodeAddAccountPolicy(ODNodeRef n, CFDictionaryRef policy, CFStringRef category, CFErrorRef *error)
{ return node_did(n, "ODNodeAddAccountPolicy", CFSTR("policy"), policy, CFSTR("category"), category, error); }
EXPORT _Bool ODNodeRemoveAccountPolicy(ODNodeRef n, CFDictionaryRef policy, CFStringRef category, CFErrorRef *error)
{ return node_did(n, "ODNodeRemoveAccountPolicy", CFSTR("policy"), policy, CFSTR("category"), category, error); }
static CFArrayRef
languages(void)
{
	const void *lang = CFSTR("en-US");
	return CFArrayCreate(0, &lang, 1, &kCFTypeArrayCallBacks);
}
EXPORT _Bool
ODNodePasswordContentCheck(ODNodeRef n, CFStringRef password, CFStringRef record, CFErrorRef *error)
{
	CFMutableDictionaryRef a;
	CFArrayRef l;
	_Bool x;

	if (error) *error = 0;
	if (!n || !password) { set_error(error, E_PARAM, 0); return 0; }
	l = languages(); a = args_new();
	arg(a, CFSTR("password"), password); arg(a, CFSTR("recordname"), record); arg(a, CFSTR("language"), l);
	x = did(n->uuid, "ODNodePasswordContentCheck", a, error);
	CFRelease(a); CFRelease(l);
	return x;
}
EXPORT _Bool
ODNodeReplaceUserRecord(ODNodeRef n, CFStringRef old, CFStringRef new, CFDictionaryRef attributes, CFStringRef password, unsigned int options, CFErrorRef *error)
{
	CFMutableDictionaryRef a;
	_Bool x;

	if (error) *error = 0;
	if (!n || !old || !new) { set_error(error, E_PARAM, 0); return 0; }
	a = args_new();
	arg(a, CFSTR("oldrecordname"), old); arg(a, CFSTR("newrecordname"), new); arg(a, CFSTR("newattributes"), attributes); arg(a, CFSTR("newpassword"), password);
	arg_num(a, CFSTR("options"), options);
	x = did(n->uuid, "ODNodeReplaceUserRecord", a, error);
	CFRelease(a);
	return x;
}

/* credentials from a Kerberos cache: not a method of the local node (the Mac answers 5100 without asking the daemon) */
EXPORT _Bool ODNodeSetCredentialsUsingKerberosCache(ODNodeRef n, CFStringRef cache, CFErrorRef *error) { set_error(error, 5100, 0); return 0; }
EXPORT _Bool ODRecordSetNodeCredentialsUsingKerberosCache(ODRecordRef r, CFStringRef cache, CFErrorRef *error) { set_error(error, 5100, 0); return 0; }
EXPORT _Bool ODNodeSetCredentialsWithSecureToken(ODNodeRef n, CFStringRef uuid, CFStringRef password, CFErrorRef *error)
{
	CFMutableDictionaryRef a;
	_Bool x;

	if (error) *error = 0;
	if (!n) { set_error(error, E_PARAM, 0); return 0; }
	a = args_new();
	arg(a, CFSTR("uuid"), uuid); arg(a, CFSTR("password"), password);
	x = node_try(n, ^_Bool(const unsigned char *node) { return did(node, "ODNodeSetCredentialsWithSecureToken", a, error); }, error);
	CFRelease(a);
	return x;
}
static CFStringRef
random_uuid_string(void)
{
	extern void uuid_generate(unsigned char *), uuid_unparse_upper(const unsigned char *, char *);
	extern CFStringRef CFStringCreateWithCString(CFAllocatorRef, const char *, unsigned);
	unsigned char u[16];
	char t[37];

	uuid_generate(u); uuid_unparse_upper(u, t);
	return CFStringCreateWithCString(0, t, UTF8);
}
/* the Mac sends the token as the password of a secure token call with a fresh UUID */
EXPORT _Bool
ODNodeSetCredentialsWithBootstrapToken(ODNodeRef n, CFStringRef token, CFErrorRef *error)
{
	CFStringRef u = random_uuid_string();
	_Bool x = ODNodeSetCredentialsWithSecureToken(n, u, token, error);

	CFRelease(u);
	return x;
}

EXPORT _Bool
ODRecordSetNodeCredentialsWithBootstrapToken(ODRecordRef r, CFStringRef token, CFErrorRef *error)
{
	if (!r) { set_error(error, E_PARAM, 0); return 0; }
	return ODNodeSetCredentialsWithBootstrapToken(r->node, token, error);
}

/* ---- secure token recovery keys ---- */

static unsigned int
recovery_bit(CFTypeRef v)
{
	/* the values the daemon names; none of them can be set up on pearOS (no APFS secure tokens) */
	if (!v || CFGetTypeID(v) != CFStringGetTypeID()) return 0;
	if (CFEqual(v, CFSTR("EBC6C064-0000-11AA-AA11-00306543ECAC"))) return 1;	/* personal recovery key */
	return 0;
}
EXPORT unsigned int
ODNodeGetSecureTokenRecoveryType(ODNodeRef n)
{
	CFTypeRef d = ODNodeCustomFunction(n, CFSTR("SecureTokenGetRecovery"), 0, 0), v;
	unsigned int r = 0;
	CFIndex i;

	if (!d) return 0;
	if (CFGetTypeID(d) == CFDictionaryGetTypeID() && (v = CFDictionaryGetValue(d, CFSTR("Result"))) != 0) {
		if (CFGetTypeID(v) == CFArrayGetTypeID()) for (i = 0; i < CFArrayGetCount(v); i++) r |= recovery_bit(CFArrayGetValueAtIndex(v, i));
		else r = recovery_bit(v);
	}
	CFRelease(d);
	return r;
}
EXPORT _Bool
ODNodeSetSecureTokenRecoveryPersonalUsingKey(ODNodeRef n, CFStringRef key, CFErrorRef *error)
{
	CFMutableDictionaryRef p = args_new();
	CFErrorRef e = 0;
	CFTypeRef x;

	arg(p, CFSTR("UUID"), CFSTR("EBC6C064-0000-11AA-AA11-00306543ECAC")); arg(p, CFSTR("Passphrase"), key);
	x = ODNodeCustomFunction(n, CFSTR("SecureTokenSetRecovery"), p, &e);
	CFRelease(p);
	if (x) CFRelease(x);
	if (error) *error = e; else if (e) CFRelease(e);
	return e == 0;
}
/* The Mac makes the key with APFS.framework, or the escrow material with the iCloud and MDM services.  pearOS has neither: these
 * report "operation not supported by the directory node". */
EXPORT CFStringRef ODNodeSetSecureTokenRecoveryPersonal(ODNodeRef n, CFErrorRef *error) { set_error(error, 10000, 0); return 0; }
EXPORT _Bool ODNodeSetSecureTokenRecoveryCloud(ODNodeRef n, CFErrorRef *error) { set_error(error, 10000, 0); return 0; }
EXPORT _Bool ODNodeSetSecureTokenRecoveryCloudUsingIdentity(ODNodeRef n, void *identity, CFErrorRef *error) { set_error(error, 10000, 0); return 0; }
EXPORT _Bool ODNodeSetSecureTokenRecoveryMasterPassword(ODNodeRef n, CFErrorRef *error) { set_error(error, 10000, 0); return 0; }

/* ---- DirectoryService references ---- */

/* The Mac asks the old DirectoryService.framework for these.  pearOS has none of its own: no reference is made. */
EXPORT unsigned int ODSessionGetDSRef(ODSessionRef s) { return 0; }
EXPORT unsigned int ODNodeGetDSRef(ODNodeRef n) { return 0; }
EXPORT ODNodeRef ODNodeCreateWithDSRef(CFAllocatorRef al, unsigned int dir, unsigned int node, _Bool close) { return 0; }

/* the old DirectoryService error numbers (the table of the Mac's function, measured) */
EXPORT int
ODConvertToLegacyErrorCode(long code)
{
	static const struct { short od, ds; } t[] = { {1000,-14015},{1001,-14016},{1002,-14270},{1003,-14000},{1100,-14350},{1101,-14149},{1102,-14353},{1103,-14354},
	    {2000,-14002},{2002,-14278},{2100,-14006},{2200,-14482},{3100,-14261},{3101,-14262},{4000,-14121},{4001,-14120},{4100,-14915},{4101,-14130},{4102,-14135},
	    {4103,-14138},{4104,-14136},{4200,-14140},{4201,-14134},{4202,-14142},{4203,-14143},{5000,-14090},{5100,-14091},{5101,-14484},{5102,-14093},{5103,-14483},
	    {5200,-14487},{5201,-14102},{5202,-14477},{5203,-14177},{5204,-14486},{5205,-14475},{5300,-14098},{5301,-14167},{5302,-14168},{5303,-14169},{5304,-14487},
	    {5305,-14167},{5400,-14162},{5401,-14161},{5402,-14165},{5403,-14170},{5404,-14171},{5405,-14172},{5406,-14173},{5407,-14174},{5408,-14480},{5500,-14175},
	    {5501,-14176},{10000,-14988},{10002,-14910} };
	unsigned i;

	if (code <= 0) return (int)code;
	for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) if (t[i].od == code) return t[i].ds;
	return -14987;
}

/* the record of the password server named by an AuthenticationAuthority */
EXPORT ODRecordRef
ODNodeCopyRecordAuthenticationData(ODNodeRef n, ODRecordRef r, CFErrorRef *error)
{
	extern Boolean CFStringHasPrefix(CFStringRef, CFStringRef), CFStringGetCString(CFStringRef, char *, CFIndex, unsigned);
	extern CFStringRef CFStringCreateWithCString(CFAllocatorRef, const char *, unsigned);
	extern int snprintf(char *, size_t, const char *, ...);
	extern CFIndex CFStringGetLength(CFStringRef);
	CFArrayRef a;
	ODRecord *found = 0;
	CFIndex i;

	if (error) *error = 0;
	a = ODRecordCopyValues(r, CFSTR("dsAttrTypeStandard:AuthenticationAuthority"), error);
	if (!a) return 0;
	for (i = 0; i < CFArrayGetCount(a); i++) {
		CFStringRef v = CFArrayGetValueAtIndex(a, i), name;
		char s[128], id[33], u[40];
		int k;

		if (!CFStringHasPrefix(v, CFSTR(";ApplePasswordServer;0x")) || CFStringGetLength(v) <= 0x36 || !CFStringGetCString(v, s, sizeof(s), UTF8)) continue;
		for (k = 0; k < 32; k++) id[k] = s[0x17 + k];
		id[32] = 0;
		snprintf(u, sizeof(u), "%.8s-%.4s-%.4s-%.4s-%.12s", id, id + 8, id + 12, id + 16, id + 20);
		name = CFStringCreateWithCString(0, u, UTF8);
		found = ODNodeCopyRecord(n, CFSTR("dsRecTypeStandard:UserAuthenticationData"), name, 0, error);
		CFRelease(name);
		break;
	}
	CFRelease(a);
	return found;
}

/* ---- records ---- */

EXPORT _Bool ODRecordSetPolicy(ODRecordRef r, CFStringRef policy, CFTypeRef value, CFErrorRef *error)
{
	const void *k = policy, *v = value;
	CFDictionaryRef d;
	_Bool x;

	if (!policy || !value) { set_error(error, E_PARAM, 0); return 0; }
	d = CFDictionaryCreate(0, &k, &v, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	x = ODRecordSetPolicies(r, d, error);
	CFRelease(d);
	return x;
}
EXPORT _Bool ODRecordRemovePolicy(ODRecordRef r, CFStringRef policy, CFErrorRef *error) { return record_did(r, "ODRecordRemovePolicy", CFSTR("policy"), policy, 0, 0, error); }
EXPORT _Bool ODRecordAddAccountPolicy(ODRecordRef r, CFDictionaryRef p, CFStringRef category, CFErrorRef *error)
{ return record_did(r, "ODRecordAddAccountPolicy", CFSTR("policy"), p, CFSTR("category"), category, error); }
EXPORT _Bool ODRecordRemoveAccountPolicy(ODRecordRef r, CFDictionaryRef p, CFStringRef category, CFErrorRef *error)
{ return record_did(r, "ODRecordRemoveAccountPolicy", CFSTR("policy"), p, CFSTR("category"), category, error); }
EXPORT CFDictionaryRef ODRecordCopySupportedPolicies(ODRecordRef r, CFErrorRef *error) { return record_ask(r, "ODRecordCopySupportedPolicies", 0, 0, 0, 0, CFSTR("policies"), error); }
EXPORT CFDictionaryRef
ODRecordCopyPasswordContentSummary(ODRecordRef r, CFErrorRef *error)
{
	CFArrayRef l = languages();
	CFTypeRef x = record_ask(r, "ODRecordCopyPasswordContentSummary", CFSTR("language"), l, 0, 0, CFSTR("content_summary"), error);

	CFRelease(l);
	return x;
}
EXPORT _Bool
ODRecordPasswordChangeAllowed(ODRecordRef r, CFStringRef password, CFErrorRef *error)
{
	CFArrayRef l;
	_Bool x;

	if (!password) { set_error(error, E_PARAM, 0); return 0; }
	l = languages();
	x = record_did(r, "ODRecordPasswordChangeAllowed", CFSTR("password"), password, CFSTR("language"), l, error);
	CFRelease(l);
	return x;
}
EXPORT _Bool ODRecordVerifyPasswordWithOptions(ODRecordRef r, CFTypeRef password, CFDictionaryRef options, CFErrorRef *error)
{ return record_did(r, "ODRecordVerifyPasswordWithOptions", CFSTR("password"), password, CFSTR("options"), options, error); }
/* what the record holds is read again from the daemon at the next use */
EXPORT _Bool
ODRecordSynchronize(ODRecordRef r, CFErrorRef *error)
{
	CFStringRef uid;
	CFTypeRef keep;

	if (error) *error = 0;
	if (!r) { set_error(error, E_PARAM, 0); return 0; }
	if ((uid = first_string(r->attrs, CFSTR("dsAttrTypeStandard:GeneratedUID"))) != 0) {
		CFMutableDictionaryRef d = args_new();
		keep = CFDictionaryGetValue(r->attrs, CFSTR("dsAttrTypeStandard:GeneratedUID"));
		CFDictionarySetValue(d, CFSTR("dsAttrTypeStandard:GeneratedUID"), keep);
		CFRelease(r->attrs);
		r->attrs = d;
	}
	CFRelease(r->wanted);
	r->wanted = CFArrayCreateMutable(0, 0, &kCFTypeArrayCallBacks);
	return 1;
}

/* ---- extended authentication ---- */

extern int pthread_mutex_lock(void *), pthread_mutex_unlock(void *);

/* the authentication types that are password calls on a record (the values are the Mac's); 0: the daemon gets the items */
static int
extauth_type(CFStringRef t)
{
	if (CFEqual(t, CFSTR("dsAuthMethodStandard:dsAuthChangePasswd"))) return 1;
	if (CFEqual(t, CFSTR("dsAuthMethodStandard:dsAuthSetPasswdAsRoot"))) return 2;
	if (CFEqual(t, CFSTR("dsAuthMethodStandard:dsAuthSetPasswd"))) return 3;
	if (CFEqual(t, CFSTR("dsAuthMethodStandard:dsAuthClearText")) || CFEqual(t, CFSTR("dsAuthMethodStandard:dsAuthNodeNativeCanUseClearText")) ||
	    CFEqual(t, CFSTR("dsAuthMethodStandard:dsAuthNodeNativeCannotUseClearText"))) return 6;
	return 0;
}
static CFStringRef
item(CFArrayRef items, CFIndex i)
{
	CFTypeRef v = i < CFArrayGetCount(items) ? CFArrayGetValueAtIndex(items, i) : 0;

	return v && CFGetTypeID(v) == CFStringGetTypeID() ? v : 0;
}
/* The items begin with the record name: [name, old, new], [name, new], [name, new, administrator, password], [name, password]. */
static _Bool
password_call(ODRecord *r, int kind, CFArrayRef items, CFErrorRef *error)
{
	CFStringRef one = item(items, 1), two = item(items, 2), three = item(items, 3);

	if (!one || (kind == 1 && !two) || (kind == 3 && (!two || !three))) { set_error(error, 5102, 0); return 0; }
	if (kind == 1) return ODRecordChangePassword(r, one, two, error);
	if (kind == 2) return ODRecordChangePassword(r, 0, one, error);
	if (kind == 3) {	/* as an administrator, on a node of its own */
		ODNode *n = ODNodeCreateCopy(0, r->node, error);
		ODRecord *own_ = 0;
		_Bool x = n && ODNodeSetCredentials(n, r->type, two, three, error) &&
		    (own_ = ODNodeCopyRecord(n, r->type, r->name, 0, error)) != 0 && ODRecordChangePassword(own_, 0, one, error);

		[own_ release];
		[n release];
		return x;
	}
	return ODRecordVerifyPassword(r, one, error);
}
/* ODNode{Set,Verify}CredentialsExtended and ODRecordVerifyPasswordExtended as the daemon serves them */
static _Bool
extended(const unsigned char *node, const char *fn, CFStringRef type, CFStringRef name, CFStringRef auth, CFArrayRef items,
    CFArrayRef *out, ODContextRef *context, CFErrorRef *error)
{
	CFMutableDictionaryRef a = args_new();
	__block _Bool no = 0;
	__block CFTypeRef ritems = 0, rcontext = 0;
	CFIndex code;

	arg(a, CFSTR("recordtype"), type); arg(a, CFSTR("recordname"), name); arg(a, CFSTR("authtype"), auth); arg(a, CFSTR("authitems"), items);
	if (context && *context) arg(a, CFSTR("context"), (*context)->data);
	code = request(node, fn, a, ^(CFDictionaryRef d) {
		CFTypeRef v = CFDictionaryGetValue(d, CFSTR("boolean"));
		if (v && CFGetTypeID(v) == CFBooleanGetTypeID() && !CFBooleanGetValue(v)) no = 1;
		if (!ritems && (v = CFDictionaryGetValue(d, CFSTR("authitems"))) != 0) ritems = CFRetain(v);
		if (!rcontext && (v = CFDictionaryGetValue(d, CFSTR("context"))) != 0) rcontext = CFRetain(v);
	}, error);
	CFRelease(a);
	if (out) *out = ritems ? ritems : CFArrayCreate(0, 0, 0, &kCFTypeArrayCallBacks);
	else if (ritems) CFRelease(ritems);
	if (context && rcontext) {
		ODContext *c = [[ODContext alloc] init];
		c->data = CFRetain(rcontext);
		[*context release];
		*context = c;
	}
	if (rcontext) CFRelease(rcontext);
	return code == 0 && !no;
}
EXPORT _Bool
ODRecordVerifyPasswordExtended(ODRecordRef r, CFStringRef auth, CFArrayRef items, CFArrayRef *out, ODContextRef *context, CFErrorRef *error)
{
	int kind;

	if (error) *error = 0;
	if (!r || !auth || !items) { set_error(error, E_PARAM, 0); return 0; }
	kind = extauth_type(auth);
	if (!kind) return extended(r->node->uuid, "ODRecordVerifyPasswordExtended", r->type, r->name, auth, items, out, context, error);
	if (out) *out = CFArrayCreate(0, 0, 0, &kCFTypeArrayCallBacks);
	return password_call(r, kind, items, error);
}
EXPORT _Bool
ODNodeSetCredentialsExtended(ODNodeRef n, CFStringRef type, CFStringRef auth, CFArrayRef items, CFArrayRef *out, ODContextRef *context, CFErrorRef *error)
{
	if (error) *error = 0;
	if (!n || !auth || !items) { set_error(error, E_PARAM, 0); return 0; }
	return node_try(n, ^_Bool(const unsigned char *node) {
		return extended(node, "ODNodeSetCredentialsExtended", type ? type : CFSTR("dsRecTypeStandard:Users"), 0, auth, items, out, context, error);
	}, error);
}
/* the password kinds are done on the record the first item names */
EXPORT _Bool
ODNodeVerifyCredentialsExtended(ODNodeRef n, CFStringRef type, CFStringRef auth, CFArrayRef items, CFArrayRef *out, ODContextRef *context, CFErrorRef *error)
{
	CFStringRef name;
	ODRecord *r;
	int kind;
	_Bool x;

	if (error) *error = 0;
	if (!n || !auth || !items) { set_error(error, E_PARAM, 0); return 0; }
	if (!type) type = CFSTR("dsRecTypeStandard:Users");
	kind = extauth_type(auth);
	if (!kind) return extended(n->uuid, "ODNodeVerifyCredentialsExtended", type, 0, auth, items, out, context, error);
	if (out) *out = CFArrayCreate(0, 0, 0, &kCFTypeArrayCallBacks);
	if (!(name = item(items, 0))) { set_error(error, 5102, 0); return 0; }
	if (!(r = ODNodeCopyRecord(n, type, name, 0, error))) {
		if (error && !*error) set_error(error, 5000, 0);
		return 0;
	}
	x = password_call(r, kind, items, error);
	[r release];
	return x;
}
EXPORT _Bool
ODRecordSetNodeCredentialsExtended(ODRecordRef r, CFStringRef type, CFStringRef auth, CFArrayRef items, CFArrayRef *out, ODContextRef *context, CFErrorRef *error)
{
	if (!r) { set_error(error, E_PARAM, 0); return 0; }
	return ODNodeSetCredentialsExtended(r->node, type, auth, items, out, context, error);
}

extern void dispatch_async(dispatch_queue_t, void (^)(void));

/* ---- membership (memberd of libinfo, as the Mac) ---- */

static int
record_uuid(ODRecord *r, unsigned char *u)
{
	extern int uuid_parse(const char *, unsigned char *);
	extern Boolean CFStringGetCString(CFStringRef, char *, CFIndex, unsigned);
	CFArrayRef a = ODRecordCopyValues(r, CFSTR("dsAttrTypeStandard:GeneratedUID"), 0);
	char s[40];
	int ok = 0;

	if (a) {
		ok = CFArrayGetCount(a) && CFStringGetCString(CFArrayGetValueAtIndex(a, 0), s, sizeof(s), UTF8) && uuid_parse(s, u) == 0;
		CFRelease(a);
	}
	return ok;
}
static _Bool
contains(ODRecord *group, ODRecord *member, int refresh, CFErrorRef *error)
{
	extern int mbr_check_membership(const unsigned char *, const unsigned char *, int *);
	extern int mbr_check_membership_refresh(const unsigned char *, const unsigned char *, int *);
	unsigned char g[16], m[16];
	int is = 0;

	if (error) *error = 0;
	if (!group || !member) { set_error(error, E_PARAM, 0); return 0; }
	if (!group->type || !(CFEqual(group->type, CFSTR("dsRecTypeStandard:Groups")) || CFEqual(group->type, CFSTR("dsRecTypeStandard:ComputerGroups")))) {
		set_error(error, 4101, 0);
		return 0;
	}
	if (record_uuid(member, m) && record_uuid(group, g)) (refresh ? mbr_check_membership_refresh : mbr_check_membership)(m, g, &is);
	return is == 1;
}
EXPORT _Bool ODRecordContainsMember(ODRecordRef g, ODRecordRef m, CFErrorRef *error) { return contains(g, m, 0, error); }
EXPORT _Bool ODRecordContainsMemberRefresh(ODRecordRef g, ODRecordRef m, CFErrorRef *error) { return contains(g, m, 1, error); }

/* The groups a record belongs to (option bit 0: also the groups those are nested in).  The block gets each group once, then a call
 * without a record. */
EXPORT _Bool
ODRecordEnumerateMembership(ODRecordRef record, unsigned int options, CFArrayRef returns, void (^block)(ODRecordRef, ODRecordRef, _Bool *))
{
	int kind = !record || !record->type ? 0 : CFEqual(record->type, CFSTR("dsRecTypeStandard:Users")) ? 1 :
	    CFEqual(record->type, CFSTR("dsRecTypeStandard:Computers")) ? 2 : CFEqual(record->type, CFSTR("dsRecTypeStandard:Groups")) ? 4 :
	    CFEqual(record->type, CFSTR("dsRecTypeStandard:ComputerGroups")) ? 8 : 0;
	extern dispatch_queue_t dispatch_get_global_queue(long, unsigned long);
	extern void dispatch_async(dispatch_queue_t, void (^)(void));
	extern void *_Block_copy(const void *);
	extern void _Block_release(const void *);
	CFMutableArrayRef ret;

	if (!kind || !block) return 0;
	ret = CFArrayCreateMutable(0, 0, &kCFTypeArrayCallBacks);
	{
		CFStringRef add[5] = { CFSTR("dsAttrTypeStandard:AppleMetaNodeLocation"), CFSTR("dsAttrTypeStandard:AppleMetaRecordName"),
		    CFSTR("dsAttrTypeStandard:RecordName"), CFSTR("dsAttrTypeStandard:GeneratedUID"), CFSTR("dsAttrTypeStandard:PrimaryGroupID") };
		CFIndex i;

		for (i = 0; returns && i < CFArrayGetCount(returns); i++) CFArrayAppendValue(ret, CFArrayGetValueAtIndex(returns, i));
		for (i = 0; i < 5; i++) if (!array_has(ret, add[i])) CFArrayAppendValue(ret, add[i]);
	}
	[record retain];
	block = _Block_copy(block);
	dispatch_async(dispatch_get_global_queue(0, 0), ^{
		CFMutableArrayRef found = CFArrayCreateMutable(0, 0, &kCFTypeArrayCallBacks), seen = CFArrayCreateMutable(0, 0, &kCFTypeArrayCallBacks);
		CFErrorRef e = 0;
		ODNode *search = ODNodeCreateWithNodeType(0, record->node->session, 0x2201, &e);
		_Bool stop = 0;
		CFIndex done = 0;

		void (^add)(CFStringRef, CFStringRef, CFTypeRef) = ^(CFStringRef type, CFStringRef attribute, CFTypeRef value) {
			CFMutableDictionaryRef a;
			if (!value || !search) return;
			a = query_args(type, attribute, 0x2001, value, ret, 0x7fffffff);
			query(search, a, ^(CFDictionaryRef res) {
				CFStringRef n = first_string(res, CFSTR("dsAttrTypeStandard:RecordName"));
				if (n && !array_has(seen, n)) {
					ODRecord *g = record_new(0, search, res, type, ret);
					CFArrayAppendValue(seen, n);
					CFArrayAppendValue(found, g);
					[g release];
				}
			}, 0);
			CFRelease(a);
		};
		void (^first)(CFStringRef, CFStringRef, CFStringRef) = ^(CFStringRef type, CFStringRef attribute, CFStringRef of) {
			CFArrayRef v = ODRecordCopyValues(record, of, 0);
			if (v && CFArrayGetCount(v)) add(type, attribute, CFArrayGetValueAtIndex(v, 0));
			if (v) CFRelease(v);
		};
		const CFStringRef groups = CFSTR("dsRecTypeStandard:Groups");

		if (kind == 1) {
			first(groups, CFSTR("dsAttrTypeStandard:PrimaryGroupID"), CFSTR("dsAttrTypeStandard:PrimaryGroupID"));
			first(groups, CFSTR("dsAttrTypeStandard:GroupMembership"), CFSTR("dsAttrTypeStandard:RecordName"));
			first(groups, CFSTR("dsAttrTypeStandard:GroupMembers"), CFSTR("dsAttrTypeStandard:GeneratedUID"));
		} else if (kind == 2) {
			first(groups, CFSTR("dsAttrTypeStandard:GroupMembers"), CFSTR("dsAttrTypeStandard:GeneratedUID"));
			first(CFSTR("dsRecTypeStandard:ComputerGroups"), CFSTR("dsAttrTypeStandard:GroupMembers"), CFSTR("dsAttrTypeStandard:GeneratedUID"));
		} else
			first(record->type, CFSTR("dsAttrTypeStandard:NestedGroups"), CFSTR("dsAttrTypeStandard:GeneratedUID"));
		if (kind == 1 || kind == 2) {
			CFArrayRef where = ODRecordCopyValues(record, CFSTR("dsAttrTypeStandard:AppleMetaNodeLocation"), 0);
			extern Boolean CFStringHasPrefix(CFStringRef, CFStringRef);
			add(groups, CFSTR("dsAttrTypeStandard:RecordName"), CFSTR("everyone"));
			if (where && CFArrayGetCount(where))
				add(groups, CFSTR("dsAttrTypeStandard:RecordName"),
				    CFStringHasPrefix(CFArrayGetValueAtIndex(where, 0), CFSTR("/Local")) ? CFSTR("localaccounts") : CFSTR("netaccounts"));
			if (where) CFRelease(where);
		}
		while (!stop && done < CFArrayGetCount(found)) {
			ODRecord *g = (ODRecord *)CFArrayGetValueAtIndex(found, done++);
			if (options & 1) {
				CFArrayRef u = ODRecordCopyValues(g, CFSTR("dsAttrTypeStandard:GeneratedUID"), 0);
				if (u && CFArrayGetCount(u)) add(groups, CFSTR("dsAttrTypeStandard:NestedGroups"), CFArrayGetValueAtIndex(u, 0));
				if (u) CFRelease(u);
			}
			block(g, record, &stop);
		}
		block(0, 0, 0);
		if (e) CFRelease(e);
		[search release];
		CFRelease(found); CFRelease(seen); CFRelease(ret);
		[record release];
		_Block_release(block);
	});
	return 1;
}

/* The members of a group: the users named in GroupMembership, the users and computers of GroupMembers, the users whose primary
 * group it is, and its nested groups (option bit 0: their members too; bit 1: not GroupMembership).  As for the membership, the
 * block gets each record once and then a call without one. */
EXPORT _Bool
ODRecordEnumerateMembers(ODRecordRef group, unsigned int options, CFArrayRef returns, void (^block)(ODRecordRef, ODRecordRef, _Bool *))
{
	extern dispatch_queue_t dispatch_get_global_queue(long, unsigned long);
	extern void *_Block_copy(const void *);
	extern void _Block_release(const void *);
	CFMutableArrayRef ret;

	if (!group || !block || !group->type ||
	    !(CFEqual(group->type, CFSTR("dsRecTypeStandard:Groups")) || CFEqual(group->type, CFSTR("dsRecTypeStandard:ComputerGroups")))) return 0;
	ret = CFArrayCreateMutable(0, 0, &kCFTypeArrayCallBacks);
	{
		CFStringRef add[8] = { CFSTR("dsAttrTypeStandard:AppleMetaNodeLocation"), CFSTR("dsAttrTypeStandard:AppleMetaRecordName"),
		    CFSTR("dsAttrTypeStandard:RecordName"), CFSTR("dsAttrTypeStandard:GeneratedUID"), CFSTR("dsAttrTypeStandard:PrimaryGroupID"),
		    CFSTR("dsAttrTypeStandard:GroupMembership"), CFSTR("dsAttrTypeStandard:GroupMembers"), CFSTR("dsAttrTypeStandard:NestedGroups") };
		CFIndex i;

		for (i = 0; returns && i < CFArrayGetCount(returns); i++) CFArrayAppendValue(ret, CFArrayGetValueAtIndex(returns, i));
		for (i = 0; i < 8; i++) if (!array_has(ret, add[i])) CFArrayAppendValue(ret, add[i]);
	}
	[group retain];
	block = _Block_copy(block);
	dispatch_async(dispatch_get_global_queue(0, 0), ^{
		CFMutableArrayRef groups = CFArrayCreateMutable(0, 0, &kCFTypeArrayCallBacks), found = CFArrayCreateMutable(0, 0, &kCFTypeArrayCallBacks),
		    seen = CFArrayCreateMutable(0, 0, &kCFTypeArrayCallBacks), parents = CFArrayCreateMutable(0, 0, &kCFTypeArrayCallBacks);
		__block ODRecord *current = group;	/* the group whose members are being asked for */
		CFErrorRef e = 0;
		ODNode *search = ODNodeCreateWithNodeType(0, group->node->session, 0x2201, &e);
		_Bool stop = 0;
		CFIndex done = 0, g = 0;

		/* records of one type whose attribute has one of the values */
		void (^add)(CFStringRef, CFStringRef, CFArrayRef) = ^(CFStringRef type, CFStringRef attribute, CFArrayRef values) {
			CFIndex i;

			for (i = 0; search && values && i < CFArrayGetCount(values); i++) {
				CFMutableDictionaryRef a = query_args(type, attribute, 0x2001, CFArrayGetValueAtIndex(values, i), ret, 0x7fffffff);
				query(search, a, ^(CFDictionaryRef res) {
					CFStringRef n = first_string(res, CFSTR("dsAttrTypeStandard:RecordName"));
					CFStringRef u = first_string(res, CFSTR("dsAttrTypeStandard:GeneratedUID"));
					if (n && !array_has(seen, u ? u : n)) {
						ODRecord *r = record_new(0, search, res, type, ret);
						CFArrayAppendValue(seen, u ? u : n);
						CFArrayAppendValue(found, r);
						CFArrayAppendValue(parents, current);
						if (CFEqual(type, group->type)) CFArrayAppendValue(groups, r);
						[r release];
					}
				}, 0);
				CFRelease(a);
			}
		};
		void (^members)(ODRecord *) = ^(ODRecord *of) {
			CFArrayRef v;

			current = of;
			if ((v = ODRecordCopyValues(of, CFSTR("dsAttrTypeStandard:NestedGroups"), 0)) != 0) { add(of->type, CFSTR("dsAttrTypeStandard:GeneratedUID"), v); CFRelease(v); }
			if (!(options & 2) && (v = ODRecordCopyValues(of, CFSTR("dsAttrTypeStandard:GroupMembership"), 0)) != 0) {
				add(CFSTR("dsRecTypeStandard:Users"), CFSTR("dsAttrTypeStandard:RecordName"), v);
				CFRelease(v);
			}
			if ((v = ODRecordCopyValues(of, CFSTR("dsAttrTypeStandard:PrimaryGroupID"), 0)) != 0) {
				add(CFSTR("dsRecTypeStandard:Users"), CFSTR("dsAttrTypeStandard:PrimaryGroupID"), v);
				CFRelease(v);
			}
			if ((v = ODRecordCopyValues(of, CFSTR("dsAttrTypeStandard:GroupMembers"), 0)) != 0) {
				add(CFSTR("dsRecTypeStandard:Users"), CFSTR("dsAttrTypeStandard:GeneratedUID"), v);
				add(CFSTR("dsRecTypeStandard:Computers"), CFSTR("dsAttrTypeStandard:GeneratedUID"), v);
				CFRelease(v);
			}
		};

		CFArrayAppendValue(seen, group->name);
		members(group);
		while (!stop) {
			for (; !stop && done < CFArrayGetCount(found); done++) block((ODRecord *)CFArrayGetValueAtIndex(parents, done), (ODRecord *)CFArrayGetValueAtIndex(found, done), &stop);
			if (stop || !(options & 1) || g >= CFArrayGetCount(groups)) break;
			members((ODRecord *)CFArrayGetValueAtIndex(groups, g++));
		}
		block(0, 0, 0);
		if (e) CFRelease(e);
		[search release];
		CFRelease(groups); CFRelease(found); CFRelease(seen); CFRelease(parents); CFRelease(ret);
		[group release];
		_Block_release(block);
	});
	return 1;
}

/* ---- queries ---- */

extern void dispatch_async(dispatch_queue_t, void (^)(void));
extern void dispatch_sync(dispatch_queue_t, void (^)(void));
extern void CFRunLoopPerformBlock(CFRunLoopRef, CFTypeRef, void (^)(void));
extern void CFRunLoopWakeUp(CFRunLoopRef);

@interface NSObject (ODInformal)
- (CFRunLoopRef)getCFRunLoop;
- (void)addOperationWithBlock:(void (^)(void))block;
- (void)query:(id)query foundResults:(id)results error:(id)error;
@end

/* on the query's serial queue */
static void
query_deliver(ODQuery *q)
{
	CFMutableArrayRef found;
	CFErrorRef e;
	void (^work)(void);
	extern void *_Block_copy(const void *);

	if (!q->done || !(q->callback || q->delegate) || !(q->loop || q->target || q->operations) || !q->results) return;
	found = q->results; q->results = 0;
	e = q->failure; q->failure = 0;
	[q retain];
	work = ^{
		if (q->callback) {
			if (CFArrayGetCount(found)) q->callback(q, found, 0, q->info);
			q->callback(q, 0, e, q->info);
		} else {
			if (CFArrayGetCount(found)) [q->delegate query:q foundResults:(id)found error:nil];
			[q->delegate query:q foundResults:nil error:(id)e];
		}
		CFRelease(found);
		if (e) CFRelease(e);
		[q release];
	};
	if (q->loop) { CFRunLoopPerformBlock(q->loop, q->mode, work); CFRunLoopWakeUp(q->loop); }
	else if (q->target) dispatch_async(q->target, work);
	else [q->operations addOperationWithBlock:work];
}

static void
query_start(ODQuery *q)		/* on the serial queue */
{
	dispatch_queue_t run;

	if (q->started) return;
	q->started = 1;
	[q retain];
	run = dispatch_queue_create("com.apple.OpenDirectory.query", 0);
	dispatch_async(run, ^{
		CFMutableArrayRef a = CFArrayCreateMutable(0, 0, &kCFTypeArrayCallBacks);
		__block CFDataRef qid = 0;
		CFErrorRef e = 0;

		request(q->node->uuid, "ODQueryCreateWithNode", q->args, ^(CFDictionaryRef d) {
			CFDictionaryRef res = CFDictionaryGetValue(d, CFSTR("result"));
			CFDataRef i = CFDictionaryGetValue(d, CFSTR("query"));
			if (i && !qid) qid = CFRetain(i);
			if (res && CFGetTypeID(res) == CFDictionaryGetTypeID()) {
				ODRecord *r = record_new(0, q->node, res, 0, CFDictionaryGetValue(q->args, CFSTR("returnattribs")));
				if (r) { CFArrayAppendValue(a, r); [r release]; }
			}
		}, &e);
		dispatch_sync(q->serial, ^{
			q->results = a; q->failure = e; q->done = 1;
			if (q->query_id) CFRelease(q->query_id);
			q->query_id = qid;
			dispatch_semaphore_signal(q->ready);
			query_deliver(q);
		});
		[q release];
	});
	dispatch_release(run);
}

static ODQuery *
query_new(ODNode *node, CFDictionaryRef args)
{
	ODQuery *q = [[ODQuery alloc] init];

	q->node = [node retain];
	q->args = args;
	q->serial = dispatch_queue_create("com.apple.OpenDirectory.ODQuery", 0);
	q->ready = dispatch_semaphore_create(0);
	return q;
}

EXPORT CFArrayRef
ODQueryCopyResults(ODQueryRef q, _Bool partial, CFErrorRef *error)
{
	__block CFMutableArrayRef a = 0;
	__block CFErrorRef e = 0;

	if (error) *error = 0;
	if (!q) { set_error(error, E_PARAM, 0); return 0; }
	dispatch_sync(q->serial, ^{ query_start(q); });
	/* as the Mac: the answer is handed out once, asking for all of it again waits until the query is run again */
	if (!partial) dispatch_semaphore_wait(q->ready, ~0ull);
	dispatch_sync(q->serial, ^{
		a = q->results; q->results = 0;
		e = q->failure; q->failure = 0;
	});
	if (e && a && !(partial && CFArrayGetCount(a))) { CFRelease(a); a = 0; }
	if (error) *error = e; else if (e) CFRelease(e);
	return a;
}
EXPORT ODQueryRef
ODQueryCreateWithNodeType(CFAllocatorRef alloc, unsigned int nodetype, CFTypeRef types, CFStringRef attribute, unsigned int match, CFTypeRef values, CFTypeRef returns, CFIndex max, CFErrorRef *error)
{
	ODNode *n = ODNodeCreateWithNodeType(alloc, 0, nodetype, error);
	ODQuery *q;

	if (!n) return 0;
	q = ODQueryCreateWithNode(alloc, n, types, attribute, match, values, returns, max, error);
	[n release];
	return q;
}
EXPORT void
ODQuerySynchronize(ODQueryRef q)
{
	if (!q) return;
	dispatch_sync(q->serial, ^{
		CFMutableDictionaryRef a;

		if (!q->started || !q->done) return;
		if (q->results) { CFRelease(q->results); q->results = 0; }
		if (q->failure) { CFRelease(q->failure); q->failure = 0; }
		dispatch_semaphore_wait(q->ready, 0);
		a = args_new();
		arg(a, CFSTR("query"), q->query_id);
		if (request(q->node->uuid, "ODQuerySynchronize", a, 0, 0) == 90002) {
			q->started = q->done = 0;
			query_start(q);
		}
		CFRelease(a);
	});
}
EXPORT void
ODQuerySetCallback(ODQueryRef q, void (*callback)(ODQueryRef, CFArrayRef, CFErrorRef, void *), void *info)
{
	if (!q) return;
	dispatch_sync(q->serial, ^{ q->callback = callback; q->info = info; });
}
static void
query_target(ODQuery *q, CFRunLoopRef loop, CFStringRef mode, dispatch_queue_t queue, id operations)
{
	extern void dispatch_retain(void *);

	dispatch_sync(q->serial, ^{
		if (loop) CFRetain(loop);
		if (mode) CFRetain(mode);
		if (queue) dispatch_retain(queue);
		[operations retain];
		if (q->loop) CFRelease(q->loop);
		if (q->mode) CFRelease(q->mode);
		if (q->target) dispatch_release(q->target);
		[q->operations release];
		q->loop = loop; q->mode = mode; q->target = queue; q->operations = operations;
		if (loop || queue || operations) { query_start(q); query_deliver(q); }
	});
}
EXPORT void ODQueryScheduleWithRunLoop(ODQueryRef q, CFRunLoopRef loop, CFStringRef mode) { if (q && loop && mode) query_target(q, loop, mode, 0, 0); }
EXPORT void ODQueryUnscheduleFromRunLoop(ODQueryRef q, CFRunLoopRef loop, CFStringRef mode) { if (q && q->loop == loop) query_target(q, 0, 0, 0, 0); }
EXPORT void ODQuerySetDispatchQueue(ODQueryRef q, dispatch_queue_t queue) { if (q) query_target(q, 0, 0, queue, 0); }

/* ---- triggers ---- */

/* A trigger watches keys of the configd dynamic store that opendirectoryd sets when records or nodes change:
 *   opendirectoryd:records;ACTIONS;NODE;TYPE;NAME[;ATTRIBUTE]      opendirectoryd:nodes|search;ACTIONS;NODE */
struct trigger_block { void *isa; int flags, reserved; void (*invoke)(void); };
@interface ODTrigger : NSObject
{
@public
	int kind;		/* 0 node, 1 record, 2 record attribute */
	CFTypeRef store;
	dispatch_queue_t queue, own;
	void *block;
}
@end

static struct {
	CFTypeRef (*Create)(CFAllocatorRef, CFStringRef, void *, void *);
	Boolean (*SetNotificationKeys)(CFTypeRef, CFArrayRef, CFArrayRef);
	Boolean (*SetDispatchQueue)(CFTypeRef, dispatch_queue_t);
} SC;

static int
sc_load(void)
{
	extern void *dlopen(const char *, int), *dlsym(void *, const char *);
	static dispatch_once_t once;

	dispatch_once(&once, ^{
		void *h = dlopen("/System/Library/Frameworks/SystemConfiguration.framework/Versions/A/SystemConfiguration", 1);
		if (!h) return;
		*(void **)&SC.Create = dlsym(h, "SCDynamicStoreCreate");
		*(void **)&SC.SetNotificationKeys = dlsym(h, "SCDynamicStoreSetNotificationKeys");
		*(void **)&SC.SetDispatchQueue = dlsym(h, "SCDynamicStoreSetDispatchQueue");
	});
	return SC.Create && SC.SetNotificationKeys && SC.SetDispatchQueue;
}

static void
trigger_fired(CFTypeRef store, CFArrayRef keys, void *info)
{
	extern CFArrayRef CFStringCreateArrayBySeparatingStrings(CFAllocatorRef, CFStringRef, CFStringRef);
	extern void *_Block_copy(const void *);
	ODTrigger *t = info;
	CFIndex i;

	for (i = 0; i < CFArrayGetCount(keys); i++) {
		CFArrayRef p = CFStringCreateArrayBySeparatingStrings(0, CFArrayGetValueAtIndex(keys, i), CFSTR(";"));
		CFIndex n = p ? CFArrayGetCount(p) : 0;

		if (t->kind == 0 ? n < 3 : n < 5) { if (p) CFRelease(p); continue; }
		[t retain];
		dispatch_async(t->queue, ^{
			if (t->kind == 0) ((void (^)(ODTrigger *, CFStringRef))t->block)(t, CFArrayGetValueAtIndex(p, 2));
			else if (t->kind == 1) ((void (^)(ODTrigger *, CFStringRef, CFStringRef, CFStringRef))t->block)(t, CFArrayGetValueAtIndex(p, 2), CFArrayGetValueAtIndex(p, 3), CFArrayGetValueAtIndex(p, 4));
			else ((void (^)(ODTrigger *, CFStringRef, CFStringRef, CFStringRef, CFStringRef))t->block)(t, CFArrayGetValueAtIndex(p, 2), CFArrayGetValueAtIndex(p, 3), CFArrayGetValueAtIndex(p, 4), n < 6 ? 0 : CFArrayGetValueAtIndex(p, 5));
			CFRelease(p);
			[t release];
		});
	}
}

/* a string, or an array of them as an alternation; 0 for nothing */
static CFStringRef
pattern(CFTypeRef v)
{
	extern CFStringRef CFStringCreateByCombiningStrings(CFAllocatorRef, CFArrayRef, CFStringRef);
	extern CFStringRef CFStringCreateWithFormat(CFAllocatorRef, CFDictionaryRef, CFStringRef, ...);
	CFStringRef joined, r;

	if (!v) return 0;
	if (CFGetTypeID(v) == CFStringGetTypeID()) return CFRetain(v);
	if (CFGetTypeID(v) != CFArrayGetTypeID() || !CFArrayGetCount(v)) return 0;
	if (CFArrayGetCount(v) == 1) return CFRetain(CFArrayGetValueAtIndex(v, 0));
	joined = CFStringCreateByCombiningStrings(0, v, CFSTR("|"));
	r = CFStringCreateWithFormat(0, 0, CFSTR("(%@)"), joined);
	CFRelease(joined);
	return r;
}
static ODTrigger *
trigger_new(int kind, CFStringRef key, dispatch_queue_t queue, void *block)
{
	struct { long version; void *info, *retain, *release, *describe; } context = { 0, 0, 0, 0, 0 };
	extern void dispatch_retain(void *);
	extern void *_Block_copy(const void *);
	const void *one = key;
	CFArrayRef patterns;
	ODTrigger *t;

	if (!key || !queue || !block || !sc_load()) return 0;
	t = [[ODTrigger alloc] init];
	t->kind = kind;
	t->queue = queue; dispatch_retain(queue);
	t->block = _Block_copy(block);
	t->own = dispatch_queue_create("com.apple.OpenDirectory.ODTrigger", 0);
	context.info = t;
	t->store = SC.Create(0, CFSTR("name"), (void *)trigger_fired, &context);
	if (!t->store) { [t release]; return 0; }
	patterns = CFArrayCreate(0, &one, 1, &kCFTypeArrayCallBacks);
	SC.SetNotificationKeys(t->store, 0, patterns);
	SC.SetDispatchQueue(t->store, t->own);
	CFRelease(patterns);
	return t;
}
static CFMutableArrayRef
actions(unsigned int flags, const CFStringRef *names, int n)
{
	CFMutableArrayRef a = CFArrayCreateMutable(0, 0, &kCFTypeArrayCallBacks);
	int i;

	for (i = 0; i < n; i++) if (flags & (1u << i)) CFArrayAppendValue(a, names[i]);
	return a;
}
static ODTrigger *
node_trigger(unsigned int flags, const CFStringRef *names, CFStringRef what, CFTypeRef node, dispatch_queue_t queue, void *block)
{
	extern CFStringRef CFStringCreateWithFormat(CFAllocatorRef, CFDictionaryRef, CFStringRef, ...);
	CFMutableArrayRef a = actions(flags, names, 4);
	CFStringRef acts = pattern(a), where = pattern(node), key = 0;
	ODTrigger *t = 0;

	if (acts || where)
		key = CFStringCreateWithFormat(0, 0, CFSTR("opendirectoryd:%@;%@;%@"), what, acts ? acts : CFSTR("[^;]+"), where ? where : CFSTR("[^;]+"));
	if (key) { t = trigger_new(0, key, queue, block); CFRelease(key); }
	if (acts) CFRelease(acts);
	if (where) CFRelease(where);
	CFRelease(a);
	return t;
}
static ODTrigger *
record_trigger(int kind, CFTypeRef acts_, CFTypeRef node, CFTypeRef type, CFTypeRef name, CFTypeRef attribute, dispatch_queue_t queue, void *block)
{
	extern CFStringRef CFStringCreateWithFormat(CFAllocatorRef, CFDictionaryRef, CFStringRef, ...);
	CFStringRef acts = pattern(acts_), w = pattern(node), t = pattern(type), n = pattern(name), a = pattern(attribute), key = 0;
	const CFStringRef any = CFSTR("[^;]+");
	ODTrigger *r = 0;

	if (acts && t) {
		if (!n && !a) key = CFStringCreateWithFormat(0, 0, CFSTR("opendirectoryd:records;%@;%@;%@.*"), acts, w ? w : any, t);
		else key = CFStringCreateWithFormat(0, 0, CFSTR("opendirectoryd:records;%@;%@;%@;%@;%@"), acts, w ? w : any, t, n ? n : any, a ? a : any);
		r = trigger_new(kind, key, queue, block);
		CFRelease(key);
	}
	if (acts) CFRelease(acts);
	if (w) CFRelease(w);
	if (t) CFRelease(t);
	if (n) CFRelease(n);
	if (a) CFRelease(a);
	return r;
}
EXPORT CFTypeID
ODTriggerGetTypeID(void)
{
	static CFRuntimeClass c = { 0, "ODTrigger" };
	static dispatch_once_t once;
	static CFTypeID id_;

	dispatch_once(&once, ^{ id_ = _CFRuntimeRegisterClass(&c); });
	return id_;
}
EXPORT ODTrigger *
ODTriggerCreateForSearch(CFAllocatorRef al, unsigned int events, CFTypeRef node, dispatch_queue_t queue, void *block)
{
	const CFStringRef names[4] = { CFSTR("add"), CFSTR("delete"), CFSTR("online"), CFSTR("offline") };
	return node_trigger(events, names, CFSTR("search"), node, queue, block);
}
EXPORT ODTrigger *
ODTriggerCreateForNodes(CFAllocatorRef al, unsigned int events, CFTypeRef node, dispatch_queue_t queue, void *block)
{
	const CFStringRef names[4] = { CFSTR("register"), CFSTR("unregister"), CFSTR("online"), CFSTR("offline") };
	return node_trigger(events, names, CFSTR("nodes"), node, queue, block);
}
EXPORT ODTrigger *
ODTriggerCreateForRecords(CFAllocatorRef al, unsigned int events, CFTypeRef node, CFTypeRef type, CFTypeRef name, dispatch_queue_t queue, void *block)
{
	const CFStringRef names[3] = { CFSTR("add"), CFSTR("delete"), CFSTR("modify") };
	CFMutableArrayRef a = actions(events, names, 3);
	ODTrigger *t = record_trigger(1, a, node, type, name, 0, queue, block);

	CFRelease(a);
	return t;
}
EXPORT ODTrigger *
ODTriggerCreateForRecordAttributes(CFAllocatorRef al, CFTypeRef node, CFTypeRef type, CFTypeRef name, CFTypeRef attribute, dispatch_queue_t queue, void *block)
{
	return record_trigger(2, CFSTR("modify"), node, type, name, attribute, queue, block);
}
EXPORT void
ODTriggerCancel(ODTrigger *t)
{
	if (t && t->store) SC.SetDispatchQueue(t->store, 0);
}

EXPORT _Bool ODSessionIsProxy(ODSessionRef s) { return 0; }	/* proxy sessions are refused by ODSessionCreate */
EXPORT _Bool ODSessionProxyAuthorizationForm(ODSessionRef s, ODNodeRef n, void *form) { return 0; }
EXPORT _Bool
ODSessionNodeNameIsLocal(ODSessionRef s, CFStringRef name)
{
	extern Boolean CFStringHasPrefix(CFStringRef, CFStringRef);
	return name && (CFEqual(name, CFSTR("/BSD/local")) || CFStringHasPrefix(name, CFSTR("/Local/")));
}

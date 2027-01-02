/* SPDX-License-Identifier: BSD-2-Clause
 * The Objective-C interface of OpenDirectory: ODSession, ODNode, ODRecord, ODQuery, ODContext.  The methods and their types are
 * those of the classes of macOS 26.7.2 (listed with the Objective-C runtime); each is the C call of the same name.  Arrays,
 * dictionaries, strings and errors are toll-free.  Included by CFOpenDirectory.m. */

/* the NSError of a call: autoreleased, into the caller's pointer when it gave one */
static void
give(id *out, CFErrorRef e)
{
	extern CFTypeRef CFAutorelease(CFTypeRef);

	if (!e) return;
	if (out) *out = (id)CFAutorelease(e); else CFRelease(e);
}
static id
own(CFTypeRef v)		/* a CF result as an autoreleased object */
{
	extern CFTypeRef CFAutorelease(CFTypeRef);

	return v ? (id)CFAutorelease(v) : nil;
}
#define BOOLCALL(x) CFErrorRef e = 0; BOOL r_ = (x); give(error, e); return r_
#define OBJCALL(x) CFErrorRef e = 0; id r_ = own(x); give(error, e); return r_

@implementation ODSession
+ (id)defaultSession
{
	static ODSession *s;
	static dispatch_once_t once;

	dispatch_once(&once, ^{ s = [[ODSession alloc] init]; });
	return s;
}
+ (id)sessionWithOptions:(id)o error:(id *)error { return [[[ODSession alloc] initWithOptions:o error:error] autorelease]; }
- (id)initWithOptions:(id)o error:(id *)error
{
	CFErrorRef e = 0;
	ODSession *s = ODSessionCreate(0, (CFDictionaryRef)o, &e);

	give(error, e);
	[self release];
	return s;
}
- (id)nodeNamesAndReturnError:(id *)error { OBJCALL(ODSessionCopyNodeNames(0, self, &e)); }
- (CFTypeID)_cfTypeID { return ODSessionGetTypeID(); }
- (struct __ODSession *)__getODSessionRef { return (struct __ODSession *)self; }
- (void)dealloc { if (options) CFRelease(options); [super dealloc]; }
@end

@implementation ODNode
+ (id)nodeWithSession:(id)s type:(unsigned int)type error:(id *)error { return [[[self alloc] initWithSession:s type:type error:error] autorelease]; }
+ (id)nodeWithSession:(id)s name:(id)n error:(id *)error { return [[[self alloc] initWithSession:s name:n error:error] autorelease]; }
+ (id)nodeWithSession:(id)s name:(id)n options:(id)o error:(id *)error { return [[[self alloc] initWithSession:s name:n options:o error:error] autorelease]; }
+ (id)nodeWithSession:(id)s type:(unsigned int)type options:(id)o error:(id *)error { return [[[self alloc] initWithSession:s type:type options:o error:error] autorelease]; }
/* the C call makes the object: the one of +alloc is given back */
- (id)initWithSession:(id)s type:(unsigned int)type error:(id *)error
{
	CFErrorRef e = 0;
	ODNode *n = ODNodeCreateWithNodeType(0, s, type, &e);

	give(error, e);
	[self release];
	return n;
}
- (id)initWithSession:(id)s name:(id)nm error:(id *)error
{
	CFErrorRef e = 0;
	ODNode *n = ODNodeCreateWithName(0, s, (CFStringRef)nm, &e);

	give(error, e);
	[self release];
	return n;
}
- (id)initWithSession:(id)s name:(id)nm options:(id)o error:(id *)error
{
	CFErrorRef e = 0;
	ODNode *n = ODNodeCreateWithNameAndOptions(0, s, (CFStringRef)nm, (CFDictionaryRef)o, &e);

	give(error, e);
	[self release];
	return n;
}
- (id)initWithSession:(id)s type:(unsigned int)type options:(id)o error:(id *)error { return [self initWithSession:s type:type error:error]; }
- (id)copyWithZone:(void *)zone { return ODNodeCreateCopy(0, self, 0); }
- (id)copy { return ODNodeCreateCopy(0, self, 0); }
- (id)description
{
	extern CFStringRef CFStringCreateWithFormat(CFAllocatorRef, CFDictionaryRef, CFStringRef, ...);
	return own(CFStringCreateWithFormat(0, 0, CFSTR("<ODNode: %p> name = '%@'"), self, name));
}
- (id)session { return session; }
- (id)nodeName { return (id)name; }
- (CFTypeID)_cfTypeID { return ODNodeGetTypeID(); }
- (struct __ODNode *)__getODNodeRef { return (struct __ODNode *)self; }
- (id)subnodeNamesAndReturnError:(id *)error { OBJCALL(ODNodeCopySubnodeNames(self, &e)); }
- (id)unreachableSubnodeNamesAndReturnError:(id *)error { OBJCALL(ODNodeCopyUnreachableSubnodeNames(self, &e)); }
- (id)nodeDetailsForKeys:(id)keys error:(id *)error { OBJCALL(ODNodeCopyDetails(self, (CFArrayRef)keys, &e)); }
- (id)supportedRecordTypesAndReturnError:(id *)error { OBJCALL(ODNodeCopySupportedRecordTypes(self, &e)); }
- (id)supportedAttributesForRecordType:(id)type error:(id *)error { OBJCALL(ODNodeCopySupportedAttributes(self, (CFStringRef)type, &e)); }
- (BOOL)setCredentialsWithRecordType:(id)type recordName:(id)nm password:(id)pw error:(id *)error
{ BOOLCALL(ODNodeSetCredentials(self, (CFStringRef)type, (CFStringRef)nm, (CFStringRef)pw, &e)); }
- (BOOL)setCredentialsWithRecordType:(id)type authenticationType:(id)auth authenticationItems:(id)items continueItems:(id *)more context:(id *)context error:(id *)error
{
	CFArrayRef out = 0;
	CFErrorRef e = 0;
	BOOL r = ODNodeSetCredentialsExtended(self, (CFStringRef)type, (CFStringRef)auth, (CFArrayRef)items, more ? &out : 0, (ODContextRef *)context, &e);

	if (more) *more = own(out);
	give(error, e);
	return r;
}
- (BOOL)verifyCredentialsWithRecordType:(id)type authenticationType:(id)auth authenticationItems:(id)items continueItems:(id *)more context:(id *)context error:(id *)error
{
	CFArrayRef out = 0;
	CFErrorRef e = 0;
	BOOL r = ODNodeVerifyCredentialsExtended(self, (CFStringRef)type, (CFStringRef)auth, (CFArrayRef)items, more ? &out : 0, (ODContextRef *)context, &e);

	if (more) *more = own(out);
	give(error, e);
	return r;
}
- (BOOL)setCredentialsUsingKerberosCache:(id)cache error:(id *)error { BOOLCALL(ODNodeSetCredentialsUsingKerberosCache(self, (CFStringRef)cache, &e)); }
- (BOOL)setCredentialsWithBootstrapToken:(id)token error:(id *)error { BOOLCALL(ODNodeSetCredentialsWithBootstrapToken(self, (CFStringRef)token, &e)); }
- (BOOL)setCredentialsWithSecureToken:(id)uuid_ password:(id)pw error:(id *)error { BOOLCALL(ODNodeSetCredentialsWithSecureToken(self, (CFStringRef)uuid_, (CFStringRef)pw, &e)); }
- (id)createRecordWithRecordType:(id)type name:(id)nm attributes:(id)attributes error:(id *)error
{ OBJCALL(ODNodeCreateRecord(self, (CFStringRef)type, (CFStringRef)nm, (CFDictionaryRef)attributes, &e)); }
- (id)recordWithRecordType:(id)type name:(id)nm attributes:(id)attributes error:(id *)error
{ OBJCALL(ODNodeCopyRecord(self, (CFStringRef)type, (CFStringRef)nm, (CFTypeRef)attributes, &e)); }
- (id)customCall:(long)code sendData:(id)data error:(id *)error { OBJCALL(ODNodeCustomCall(self, code, (CFDataRef)data, &e)); }
- (id)customFunction:(id)function payload:(id)payload error:(id *)error { OBJCALL(ODNodeCustomFunction(self, (CFStringRef)function, (CFTypeRef)payload, &e)); }
- (id)customFunction:(id)function data:(id)data error:(id *)error { OBJCALL(ODNodeCustomFunction(self, (CFStringRef)function, (CFTypeRef)data, &e)); }
- (id)policiesAndReturnError:(id *)error { OBJCALL(ODNodeCopyPolicies(self, &e)); }
- (id)supportedPoliciesAndReturnError:(id *)error { OBJCALL(ODNodeCopySupportedPolicies(self, &e)); }
- (BOOL)setPolicies:(id)p error:(id *)error { BOOLCALL(ODNodeSetPolicies(self, (CFDictionaryRef)p, &e)); }
- (BOOL)setPolicy:(id)policy value:(id)value error:(id *)error { BOOLCALL(ODNodeSetPolicy(self, (CFStringRef)policy, (CFTypeRef)value, &e)); }
- (BOOL)removePolicy:(id)policy error:(id *)error { BOOLCALL(ODNodeRemovePolicy(self, (CFStringRef)policy, &e)); }
- (id)accountPoliciesAndReturnError:(id *)error { OBJCALL(ODNodeCopyAccountPolicies(self, &e)); }
- (BOOL)setAccountPolicies:(id)p error:(id *)error { BOOLCALL(ODNodeSetAccountPolicies(self, (CFDictionaryRef)p, &e)); }
- (BOOL)addAccountPolicy:(id)p toCategory:(id)category error:(id *)error { BOOLCALL(ODNodeAddAccountPolicy(self, (CFDictionaryRef)p, (CFStringRef)category, &e)); }
- (BOOL)removeAccountPolicy:(id)p fromCategory:(id)category error:(id *)error { BOOLCALL(ODNodeRemoveAccountPolicy(self, (CFDictionaryRef)p, (CFStringRef)category, &e)); }
- (BOOL)passwordContentCheck:(id)pw forRecordName:(id)nm error:(id *)error { BOOLCALL(ODNodePasswordContentCheck(self, (CFStringRef)pw, (CFStringRef)nm, &e)); }
- (BOOL)replaceUserRecord:(id)old withRecord:(id)new_ attributes:(id)attributes password:(id)pw options:(unsigned int)o error:(id *)error
{ BOOLCALL(ODNodeReplaceUserRecord(self, (CFStringRef)old, (CFStringRef)new_, (CFDictionaryRef)attributes, (CFStringRef)pw, o, &e)); }
- (unsigned int)secureTokenRecoveryType { return ODNodeGetSecureTokenRecoveryType(self); }
- (id)setSecureTokenRecoveryPersonalAndReturnError:(id *)error { OBJCALL(ODNodeSetSecureTokenRecoveryPersonal(self, &e)); }
- (BOOL)setSecureTokenRecoveryPersonalKey:(id)key error:(id *)error { BOOLCALL(ODNodeSetSecureTokenRecoveryPersonalUsingKey(self, (CFStringRef)key, &e)); }
- (BOOL)setSecureTokenRecoveryCloudAndReturnError:(id *)error { BOOLCALL(ODNodeSetSecureTokenRecoveryCloud(self, &e)); }
- (BOOL)setSecureTokenRecoveryCloudUsingIdentity:(void *)identity error:(id *)error { BOOLCALL(ODNodeSetSecureTokenRecoveryCloudUsingIdentity(self, identity, &e)); }
- (BOOL)setSecureTokenRecoveryMasterPasswordAndReturnError:(id *)error { BOOLCALL(ODNodeSetSecureTokenRecoveryMasterPassword(self, &e)); }
- (void)dealloc
{
	/* the shared daemon node of a name stays; one of its own (with credentials, or made with options) is given back */
	if (name) {
		if (!shared) request(uuid, "ODNodeRelease", 0, 0, 0);
		CFRelease(name);
	}
	[session release];
	[super dealloc];
}
@end

typedef void (^member_block)(ODRecordRef, ODRecordRef, _Bool *);

@interface NSObject (ODBlockOperation)
+ (id)blockOperationWithBlock:(void (^)(void))block;
@end

static id
enumeration(_Bool (*call)(ODRecordRef, unsigned int, CFArrayRef, member_block), ODRecord *r, unsigned int options, id returns, id block)
{
	extern id objc_getClass(const char *);
	member_block theirs = (member_block)block;

	if (!theirs) return nil;
	return [objc_getClass("NSBlockOperation") blockOperationWithBlock:^{
		dispatch_semaphore_t end = dispatch_semaphore_create(0);

		if (call(r, options, (CFArrayRef)returns, ^(ODRecordRef group, ODRecordRef member, _Bool *stop) {
			if (group || member) theirs(group, member, stop);
			else dispatch_semaphore_signal(end);
		}))
			dispatch_semaphore_wait(end, ~0ull);
		dispatch_release(end);
	}];
}

@implementation ODRecord
+ (BOOL)accessInstanceVariablesDirectly { return NO; }
- (CFTypeID)_cfTypeID { return ODRecordGetTypeID(); }
- (struct __ODRecord *)__getODRecordRef { return (struct __ODRecord *)self; }
- (id)description
{
	extern CFStringRef CFStringCreateWithFormat(CFAllocatorRef, CFDictionaryRef, CFStringRef, ...);
	return own(CFStringCreateWithFormat(0, 0, CFSTR("<ODRecord: %p> type = '%@', name = '%@'"), self, type, name));
}
/* key-value coding: an attribute name is a key */
- (id)valueForUndefinedKey:(id)key { return own(ODRecordCopyValues(self, (CFStringRef)key, 0)); }
- (id)recordType { return (id)type; }
- (id)recordName { return (id)name; }
- (BOOL)synchronizeAndReturnError:(id *)error { BOOLCALL(ODRecordSynchronize(self, &e)); }
- (id)valuesForAttribute:(id)attribute error:(id *)error { OBJCALL(ODRecordCopyValues(self, (CFStringRef)attribute, &e)); }
- (id)recordDetailsForAttributes:(id)attributes error:(id *)error { OBJCALL(ODRecordCopyDetails(self, (CFArrayRef)attributes, &e)); }
- (BOOL)setValue:(id)value forAttribute:(id)attribute error:(id *)error { BOOLCALL(ODRecordSetValue(self, (CFStringRef)attribute, (CFTypeRef)value, &e)); }
- (BOOL)addValue:(id)value toAttribute:(id)attribute error:(id *)error { BOOLCALL(ODRecordAddValue(self, (CFStringRef)attribute, (CFTypeRef)value, &e)); }
- (BOOL)removeValue:(id)value fromAttribute:(id)attribute error:(id *)error { BOOLCALL(ODRecordRemoveValue(self, (CFStringRef)attribute, (CFTypeRef)value, &e)); }
- (BOOL)removeValuesForAttribute:(id)attribute error:(id *)error
{
	CFArrayRef none = CFArrayCreate(0, 0, 0, &kCFTypeArrayCallBacks);
	CFErrorRef e = 0;
	BOOL r = ODRecordSetValue(self, (CFStringRef)attribute, none, &e);

	CFRelease(none);
	give(error, e);
	return r;
}
- (BOOL)deleteRecordAndReturnError:(id *)error { BOOLCALL(ODRecordDelete(self, &e)); }
- (BOOL)setNodeCredentials:(id)user password:(id)pw error:(id *)error { BOOLCALL(ODRecordSetNodeCredentials(self, (CFStringRef)user, (CFStringRef)pw, &e)); }
- (BOOL)setNodeCredentialsWithBootstrapToken:(id)token error:(id *)error { BOOLCALL(ODRecordSetNodeCredentialsWithBootstrapToken(self, (CFStringRef)token, &e)); }
- (BOOL)setNodeCredentialsUsingKerberosCache:(id)cache error:(id *)error { BOOLCALL(ODRecordSetNodeCredentialsUsingKerberosCache(self, (CFStringRef)cache, &e)); }
- (BOOL)setNodeCredentialsWithRecordType:(id)t authenticationType:(id)auth authenticationItems:(id)items continueItems:(id *)more context:(id *)context error:(id *)error
{ return [node setCredentialsWithRecordType:t authenticationType:auth authenticationItems:items continueItems:more context:context error:error]; }
- (BOOL)verifyPassword:(id)pw error:(id *)error { BOOLCALL(ODRecordVerifyPassword(self, (CFStringRef)pw, &e)); }
- (BOOL)verifyPassword:(id)pw withOptions:(id)o error:(id *)error { BOOLCALL(ODRecordVerifyPasswordWithOptions(self, (CFTypeRef)pw, (CFDictionaryRef)o, &e)); }
- (BOOL)verifyExtendedWithAuthenticationType:(id)auth authenticationItems:(id)items continueItems:(id *)more context:(id *)context error:(id *)error
{
	CFArrayRef out = 0;
	CFErrorRef e = 0;
	BOOL r = ODRecordVerifyPasswordExtended(self, (CFStringRef)auth, (CFArrayRef)items, more ? &out : 0, (ODContextRef *)context, &e);

	if (more) *more = own(out);
	give(error, e);
	return r;
}
- (BOOL)changePassword:(id)old toPassword:(id)new_ error:(id *)error { BOOLCALL(ODRecordChangePassword(self, (CFStringRef)old, (CFStringRef)new_, &e)); }
- (BOOL)addMemberRecord:(id)member error:(id *)error { BOOLCALL(ODRecordAddMember(self, member, &e)); }
- (BOOL)removeMemberRecord:(id)member error:(id *)error { BOOLCALL(ODRecordRemoveMember(self, member, &e)); }
- (BOOL)isMemberRecord:(id)member error:(id *)error { BOOLCALL(ODRecordContainsMember(self, member, &e)); }
- (BOOL)isMemberRecordRefresh:(id)member error:(id *)error { BOOLCALL(ODRecordContainsMemberRefresh(self, member, &e)); }
/* as on a Mac: an NSBlockOperation that the caller starts; it ends when the enumeration has, the last call is not passed on */
- (id)enumerateMembersWithOptions:(unsigned int)o returnAttributes:(id)attributes usingBlock:(id)block
{
	return enumeration(ODRecordEnumerateMembers, self, o, attributes, block);
}
- (id)enumerateMembershipWithOptions:(unsigned int)o returnAttributes:(id)attributes usingBlock:(id)block
{
	return enumeration(ODRecordEnumerateMembership, self, o, attributes, block);
}
- (id)policiesAndReturnError:(id *)error { OBJCALL(ODRecordCopyPolicies(self, &e)); }
- (id)effectivePoliciesAndReturnError:(id *)error { OBJCALL(ODRecordCopyEffectivePolicies(self, &e)); }
- (id)supportedPoliciesAndReturnError:(id *)error { OBJCALL(ODRecordCopySupportedPolicies(self, &e)); }
/* the Mac's method asks for the effective policies */
- (id)passwordPolicyAndReturnError:(id *)error { OBJCALL(ODRecordCopyEffectivePolicies(self, &e)); }
- (id)passwordContentSummaryAndReturnError:(id *)error { OBJCALL(ODRecordCopyPasswordContentSummary(self, &e)); }
- (BOOL)setPolicies:(id)p error:(id *)error { BOOLCALL(ODRecordSetPolicies(self, (CFDictionaryRef)p, &e)); }
- (BOOL)setPolicy:(id)policy value:(id)value error:(id *)error { BOOLCALL(ODRecordSetPolicy(self, (CFStringRef)policy, (CFTypeRef)value, &e)); }
- (BOOL)removePolicy:(id)policy error:(id *)error { BOOLCALL(ODRecordRemovePolicy(self, (CFStringRef)policy, &e)); }
- (id)accountPoliciesAndReturnError:(id *)error { OBJCALL(ODRecordCopyAccountPolicies(self, &e)); }
- (BOOL)setAccountPolicies:(id)p error:(id *)error { BOOLCALL(ODRecordSetAccountPolicies(self, (CFDictionaryRef)p, &e)); }
- (BOOL)addAccountPolicy:(id)p toCategory:(id)category error:(id *)error { BOOLCALL(ODRecordAddAccountPolicy(self, (CFDictionaryRef)p, (CFStringRef)category, &e)); }
- (BOOL)removeAccountPolicy:(id)p fromCategory:(id)category error:(id *)error { BOOLCALL(ODRecordRemoveAccountPolicy(self, (CFDictionaryRef)p, (CFStringRef)category, &e)); }
- (BOOL)authenticationAllowedAndReturnError:(id *)error { BOOLCALL(ODRecordAuthenticationAllowed(self, &e)); }
- (BOOL)passwordChangeAllowed:(id)pw error:(id *)error { BOOLCALL(ODRecordPasswordChangeAllowed(self, (CFStringRef)pw, &e)); }
- (BOOL)willPasswordExpire:(unsigned long)within { return ODRecordWillPasswordExpire(self, within); }
- (BOOL)willAuthenticationsExpire:(unsigned long)within { return ODRecordWillAuthenticationsExpire(self, within); }
- (long long)secondsUntilPasswordExpires { return ODRecordSecondsUntilPasswordExpires(self); }
- (long long)secondsUntilAuthenticationsExpire { return ODRecordSecondsUntilAuthenticationsExpire(self); }
- (void)dealloc
{
	[node release];
	if (type) CFRelease(type);
	if (name) CFRelease(name);
	if (attrs) CFRelease(attrs);
	if (wanted) CFRelease(wanted);
	[super dealloc];
}
@end

@interface NSObject (ODRunLoop)
- (CFRunLoopRef)getCFRunLoop;
@end

@implementation ODQuery
+ (id)queryWithNode:(id)n forRecordTypes:(id)types attribute:(id)attribute matchType:(unsigned int)match queryValues:(id)values returnAttributes:(id)returns maximumResults:(long)max error:(id *)error
{
	return [[[ODQuery alloc] initWithNode:n forRecordTypes:types attribute:attribute matchType:match queryValues:values returnAttributes:returns maximumResults:max error:error] autorelease];
}
- (id)initWithNode:(id)n forRecordTypes:(id)types attribute:(id)attribute matchType:(unsigned int)match queryValues:(id)values returnAttributes:(id)returns maximumResults:(long)max error:(id *)error
{
	CFErrorRef e = 0;
	ODQuery *q = ODQueryCreateWithNode(0, n, (CFTypeRef)types, (CFStringRef)attribute, match, (CFTypeRef)values, (CFTypeRef)returns, max, &e);

	give(error, e);
	[self release];
	return q;
}
- (CFTypeID)_cfTypeID { return ODQueryGetTypeID(); }
- (struct __ODQuery *)__getODQueryRef { return (struct __ODQuery *)self; }
- (id)copyWithZone:(void *)zone
{
	return query_new(node, CFDictionaryCreateCopy(0, args));
}
- (id)copy { return [self copyWithZone:0]; }
- (id)description
{
	extern CFStringRef CFStringCreateWithFormat(CFAllocatorRef, CFDictionaryRef, CFStringRef, ...);
	return own(CFStringCreateWithFormat(0, 0, CFSTR("<ODQuery: %p> %@"), self, args));
}
- (id)delegate { return delegate; }
- (void)setDelegate:(id)d
{
	dispatch_sync(serial, ^{ delegate = d; query_deliver(self); });
}
- (id)operationQueue { return operations; }
- (void)setOperationQueue:(id)q { query_target(self, 0, 0, 0, q); }
- (void)scheduleInRunLoop:(id)runLoop forMode:(id)m { ODQueryScheduleWithRunLoop(self, [runLoop getCFRunLoop], (CFStringRef)m); }
- (void)removeFromRunLoop:(id)runLoop forMode:(id)m { ODQueryUnscheduleFromRunLoop(self, [runLoop getCFRunLoop], (CFStringRef)m); }
- (void)synchronize { ODQuerySynchronize(self); }
- (id)resultsAllowingPartial:(BOOL)partial error:(id *)error { OBJCALL(ODQueryCopyResults(self, partial, &e)); }
- (void)dealloc
{
	[node release];
	if (args) CFRelease(args);
	if (results) CFRelease(results);
	if (failure) CFRelease(failure);
	if (query_id) CFRelease(query_id);
	if (loop) CFRelease(loop);
	if (mode) CFRelease(mode);
	if (target) dispatch_release(target);
	[operations release];
	if (serial) dispatch_release(serial);
	if (ready) dispatch_release(ready);
	[super dealloc];
}
@end

@implementation ODContext
- (CFTypeID)_cfTypeID { return ODContextGetTypeID(); }
- (void)dealloc
{
	if (data) {
		CFMutableDictionaryRef a = args_new();
		arg(a, CFSTR("context"), data);
		request(0, "ODContextRelease", a, 0, 0);
		CFRelease(a);
		CFRelease(data);
	}
	[super dealloc];
}
@end

@implementation ODTrigger
- (CFTypeID)_cfTypeID { return ODTriggerGetTypeID(); }
- (void)dealloc
{
	extern void _Block_release(const void *);

	if (store) { SC.SetDispatchQueue(store, 0); CFRelease(store); }
	if (queue) dispatch_release(queue);
	if (own) dispatch_release(own);
	if (block) _Block_release(block);
	[super dealloc];
}
@end

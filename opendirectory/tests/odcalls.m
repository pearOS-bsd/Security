/* SPDX-License-Identifier: BSD-2-Clause
 * Calls the whole public interface of OpenDirectory.framework (C and Objective-C) and prints what comes back, without addresses, so
 * that Apple's framework and ours can be compared (tests/calls.sh).   odcalls SECTION USER PASSWORD
 * USER is a throw-away account; the sections that change things work on it and on records they create themselves. */
#import <Foundation/Foundation.h>
#import <OpenDirectory/OpenDirectory.h>
#import <objc/runtime.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* exported by the framework, not in its headers */
extern bool ODNodeVerifyCredentialsExtended(ODNodeRef, ODRecordType, CFStringRef, CFArrayRef, CFArrayRef *, ODContextRef *, CFErrorRef *);
extern bool ODSessionNodeNameIsLocal(ODSessionRef, CFStringRef);
@interface ODRecord (Private)
- (BOOL)verifyPassword:(NSString *)password withOptions:(NSDictionary *)options error:(NSError **)error;
- (NSDictionary *)passwordContentSummaryAndReturnError:(NSError **)error;
- (BOOL)isMemberRecordRefresh:(ODRecord *)record error:(NSError **)error;
- (NSBlockOperation *)enumerateMembersWithOptions:(uint32_t)options returnAttributes:(id)attributes usingBlock:(void (^)(ODRecord *group, ODRecord *member, BOOL *stop))block;
- (NSBlockOperation *)enumerateMembershipWithOptions:(uint32_t)options returnAttributes:(id)attributes usingBlock:(void (^)(ODRecord *group, ODRecord *member, BOOL *stop))block;
@end
@interface ODNode (Private)
- (BOOL)replaceUserRecord:(NSString *)old withRecord:(NSString *)new_ attributes:(NSDictionary *)attributes password:(NSString *)password options:(uint32_t)options error:(NSError **)error;
- (BOOL)setCredentialsWithBootstrapToken:(NSString *)token error:(NSError **)error;
- (BOOL)setCredentialsWithSecureToken:(NSString *)uuid password:(NSString *)password error:(NSError **)error;
@end

static CFErrorRef e;
static const char *secret;

static NSString *
show(id v)
{
	if (!v) return @"(null)";
	if ([v isKindOfClass:[NSString class]]) return v;
	if ([v isKindOfClass:[NSData class]]) return @"(data)";
	if ([v isKindOfClass:[NSNumber class]]) return [v stringValue];
	if ([v isKindOfClass:[NSArray class]]) {
		NSMutableArray *a = [NSMutableArray array];
		for (id x in v) [a addObject:show(x)];
		return [NSString stringWithFormat:@"[%@]", [a componentsJoinedByString:@","]];
	}
	if ([v isKindOfClass:[NSDictionary class]]) {
		NSMutableArray *a = [NSMutableArray array];
		for (id k in [[v allKeys] sortedArrayUsingSelector:@selector(compare:)]) {
			NSString *s = show([v objectForKey:k]);
			/* values that are new on every run */
			if ([k rangeOfString:@"accountPolicyData"].length || [k rangeOfString:@"GeneratedUID"].length || [k rangeOfString:@"ShadowHash"].length ||
			    [k rangeOfString:@"record_daemon_version"].length || [k rangeOfString:@"Time"].length || [k rangeOfString:@"AuthenticationAuthority"].length) s = @"-";
			[a addObject:[NSString stringWithFormat:@"%@=%@", k, s]];
		}
		return [NSString stringWithFormat:@"{%@}", [a componentsJoinedByString:@";"]];
	}
	if ([v isKindOfClass:[ODRecord class]]) return [NSString stringWithFormat:@"record(%@ %@)", [v recordType], [v recordName]];
	if ([v isKindOfClass:[ODNode class]]) return [NSString stringWithFormat:@"node(%@)", [v nodeName]];
	return [NSString stringWithFormat:@"object(%s)", object_getClassName(v)];
}
static void
say(const char *label, id result, NSError *err)
{
	printf("%s: %s error %ld\n", label, [show(result) UTF8String], (long)[err code]);
}
#define C_BOOL(label, x) do { e = 0; bool r_ = (x); printf("%s: %d error %ld\n", label, r_, e ? (long)CFErrorGetCode(e) : 0); } while (0)
#define C_OBJ(label, x) do { e = 0; id r_ = (__bridge id)(x); say(label, r_, (__bridge NSError *)e); } while (0)
/* Objective-C calls: the NSError starts as nil, and what is left in it is printed */
#define O_OBJ(label, ...) do { NSError *er = nil; id r_ = (__VA_ARGS__); say(label, r_, er); } while (0)
#define O_BOOL(label, x) do { NSError *er = nil; BOOL r_ = (x); printf("%s: %d error %ld\n", label, (int)r_, (long)[er code]); } while (0)

static void
reads(ODNode *node, ODRecord *rec, NSString *user)
{
	ODNodeRef n = (__bridge ODNodeRef)node;
	ODRecordRef r = (__bridge ODRecordRef)rec;

	printf("type ids bridged: %d %d %d %d\n", CFGetTypeID((__bridge CFTypeRef)[ODSession defaultSession]) == ODSessionGetTypeID(),
	    CFGetTypeID(n) == ODNodeGetTypeID(), r && CFGetTypeID(r) == ODRecordGetTypeID(), ODQueryGetTypeID() != 0 && ODContextGetTypeID() != 0);
	printf("classes: %d %d %d\n", [node isKindOfClass:[ODNode class]], [rec isKindOfClass:[ODRecord class]], [[ODSession defaultSession] isKindOfClass:[ODSession class]]);
	O_OBJ("session names", [[ODSession defaultSession] nodeNamesAndReturnError:&er]);
	O_OBJ("session with options", [ODSession sessionWithOptions:nil error:&er] ? @"yes" : nil);
	printf("node name %s\n", [node.nodeName UTF8String]);
	O_OBJ("node by type", [ODNode nodeWithSession:[ODSession defaultSession] type:kODNodeTypeLocalNodes error:&er]);
	O_OBJ("node unknown", [ODNode nodeWithSession:[ODSession defaultSession] name:@"/au-no-node" error:&er]);
	O_OBJ("node init", [[ODNode alloc] initWithSession:nil name:@"/Local/Default" error:&er]);
	O_OBJ("node copy", [node copy]);
	C_OBJ("node copy C", ODNodeCreateCopy(0, n, &e));
	O_OBJ("subnodes", [node subnodeNamesAndReturnError:&er]);
	O_OBJ("unreachable", [node unreachableSubnodeNamesAndReturnError:&er]);
	O_OBJ("node details", [node nodeDetailsForKeys:@[kODAttributeTypeStreet] error:&er]);
	O_OBJ("record types", [[node supportedRecordTypesAndReturnError:&er] containsObject:kODRecordTypeUsers] ? @"has users" : nil);
	O_OBJ("attributes", [[node supportedAttributesForRecordType:kODRecordTypeUsers error:&er] containsObject:kODAttributeTypeRecordName] ? @"has name" : nil);
	O_OBJ("node policies", [node policiesAndReturnError:&er] ? @"yes" : nil);
	O_OBJ("node account policies", [node accountPoliciesAndReturnError:&er] ? @"yes" : nil);
	O_OBJ("node supported policies", [node supportedPoliciesAndReturnError:&er] ? @"yes" : nil);
	O_BOOL("content check", [node passwordContentCheck:@"Aa1-longer-password" forRecordName:user error:&er]);

	O_OBJ("record", [node recordWithRecordType:kODRecordTypeUsers name:user attributes:nil error:&er]);
	O_OBJ("no record", [node recordWithRecordType:kODRecordTypeUsers name:@"au-no-such" attributes:nil error:&er]);
	printf("name %s type %s\n", [rec.recordName UTF8String], [rec.recordType UTF8String]);
	O_OBJ("values", [rec valuesForAttribute:kODAttributeTypeUniqueID error:&er]);
	O_OBJ("no values", [rec valuesForAttribute:@"dsAttrTypeStandard:Nothing" error:&er]);
	O_OBJ("details", [rec recordDetailsForAttributes:@[kODAttributeTypeUserShell, kODAttributeTypeRecordName] error:&er]);
	printf("kvc shell: %s\n", [show([(id)rec valueForKey:kODAttributeTypeUserShell]) UTF8String]);
	O_BOOL("synchronize", [rec synchronizeAndReturnError:&er]);
	C_BOOL("synchronize C", ODRecordSynchronize(r, &e));
	O_BOOL("auth allowed", [rec authenticationAllowedAndReturnError:&er]);
	O_BOOL("change allowed", [rec passwordChangeAllowed:@"Aa1-longer-password" error:&er]);
	O_BOOL("verify wrong", [rec verifyPassword:@"not-it" error:&er]);
	O_BOOL("verify right", [rec verifyPassword:@(secret) error:&er]);
	O_BOOL("verify options", [rec verifyPassword:@(secret) withOptions:nil error:&er]);
	O_OBJ("policies", [rec policiesAndReturnError:&er] ? @"yes" : nil);
	O_OBJ("effective", [rec effectivePoliciesAndReturnError:&er] ? @"yes" : nil);
	O_OBJ("account policies", [rec accountPoliciesAndReturnError:&er] ? @"yes" : nil);
	O_OBJ("password policy", [rec passwordPolicyAndReturnError:&er] ? @"yes" : nil);
	O_OBJ("supported policies", [rec supportedPoliciesAndReturnError:&er] ? @"yes" : nil);
	O_OBJ("content summary", [rec passwordContentSummaryAndReturnError:&er] ? @"yes" : nil);
	printf("expires %lld %lld %d %d\n", (long long)rec.secondsUntilPasswordExpires, (long long)rec.secondsUntilAuthenticationsExpire,
	    [rec willPasswordExpire:100], [rec willAuthenticationsExpire:100]);
	e = 0;
	{
		CFArrayRef items = (__bridge CFArrayRef)@[user, @(secret)], out = 0;
		ODContextRef ctx = 0;
		bool ok = ODRecordVerifyPasswordExtended(r, kODAuthenticationTypeClearText, (__bridge CFArrayRef)@[@(secret)], &out, &ctx, &e);
		printf("verify extended: %d error %ld out %d ctx %d\n", ok, e ? (long)CFErrorGetCode(e) : 0, out != 0, ctx != 0);
		e = 0; out = 0;
		ok = ODNodeVerifyCredentialsExtended(n, kODRecordTypeUsers, kODAuthenticationTypeClearText, items, &out, &ctx, &e);
		printf("node verify extended: %d error %ld\n", ok, e ? (long)CFErrorGetCode(e) : 0);
		e = 0;
		ok = ODNodeCustomCall(n, 99999, 0, &e) != 0;
		printf("custom call: %d error %ld\n", ok, e ? (long)CFErrorGetCode(e) : 0);
		e = 0;
		ok = ODNodeCustomFunction(n, CFSTR("au:nothing"), 0, &e) != 0;
		printf("custom function: %d error %ld\n", ok, e ? (long)CFErrorGetCode(e) : 0);
	}
	C_BOOL("session local", ODSessionNodeNameIsLocal((__bridge ODSessionRef)[ODSession defaultSession], CFSTR("/Local/Default")));
}

static void
queries(ODNode *node, NSString *user)
{
	NSError *er = nil;
	ODQuery *q = [ODQuery queryWithNode:node forRecordTypes:kODRecordTypeUsers attribute:kODAttributeTypeRecordName matchType:kODMatchEqualTo queryValues:user returnAttributes:nil maximumResults:0 error:&er];

	printf("query class: %d\n", [q isKindOfClass:[ODQuery class]]);
	say("results", [q resultsAllowingPartial:NO error:&er], er);
	[q synchronize];	/* asking for results again then waits for changes: not asked */
	q = [[ODQuery alloc] initWithNode:node forRecordTypes:@[kODRecordTypeUsers] attribute:kODAttributeTypeRecordName matchType:kODMatchBeginsWith queryValues:@[user] returnAttributes:kODAttributeTypeUniqueID maximumResults:5 error:&er];
	say("begins with", [q resultsAllowingPartial:NO error:&er], er);
	e = 0;
	ODQueryRef c = ODQueryCreateWithNodeType(0, kODNodeTypeAuthentication, kODRecordTypeUsers, kODAttributeTypeRecordName, kODMatchEqualTo, (__bridge CFStringRef)user, 0, 0, &e);
	printf("query with node type: %d error %ld\n", c != 0, e ? (long)CFErrorGetCode(e) : 0);
	if (c) C_OBJ("its results", ODQueryCopyResults(c, false, &e));
}

@interface Delegate : NSObject <ODQueryDelegate> {
@public
	int found, done;
}
@end
@implementation Delegate
- (void)query:(ODQuery *)q foundResults:(NSArray *)results error:(NSError *)error
{
	if (results) found += (int)[results count];
	else { done = 1; printf("delegate: last call, error %ld\n", (long)[error code]); }
	if (results && error) printf("delegate: results with error %ld\n", (long)[error code]);
}
@end

static int cb_found, cb_done;
static void
callback(ODQueryRef q, CFArrayRef results, CFErrorRef error, void *info)
{
	if (results) cb_found += (int)CFArrayGetCount(results);
	else { cb_done = 1; printf("callback: last call, error %ld info %d\n", error ? (long)CFErrorGetCode(error) : 0, info == &cb_found); }
}

static void
loop_until(int *flag)
{
	for (int i = 0; i < 200 && !*flag; i++) [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
}

/* the C callback on a run loop: a section of its own (Apple's framework gives 90000 or crashes here from one run to the next) */
static void
callback_query(ODNode *node, NSString *user)
{
	ODQueryRef c = ODQueryCreateWithNode(0, (__bridge ODNodeRef)node, kODRecordTypeUsers, kODAttributeTypeRecordName, kODMatchEqualTo, (__bridge CFStringRef)user, 0, 0, 0);
	ODQuerySetCallback(c, callback, &cb_found);
	ODQueryScheduleWithRunLoop(c, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
	loop_until(&cb_done);
	printf("callback: %d records, done %d\n", cb_found, cb_done);
	ODQueryUnscheduleFromRunLoop(c, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
}

static void
async_queries(ODNode *node, NSString *user)
{
	ODQuery *q = [ODQuery queryWithNode:node forRecordTypes:kODRecordTypeUsers attribute:kODAttributeTypeRecordName matchType:kODMatchEqualTo queryValues:user returnAttributes:nil maximumResults:0 error:NULL];
	Delegate *d = [Delegate new];

	q.delegate = d;
	printf("delegate set %d queue %d\n", q.delegate == d, q.operationQueue != nil);
	[q scheduleInRunLoop:[NSRunLoop currentRunLoop] forMode:NSDefaultRunLoopMode];
	loop_until(&d->done);
	printf("delegate: %d records, done %d\n", d->found, d->done);
	[q removeFromRunLoop:[NSRunLoop currentRunLoop] forMode:NSDefaultRunLoopMode];

	Delegate *d2 = [Delegate new];
	q = [ODQuery queryWithNode:node forRecordTypes:kODRecordTypeUsers attribute:kODAttributeTypeRecordName matchType:kODMatchEqualTo queryValues:user returnAttributes:nil maximumResults:0 error:NULL];
	q.delegate = d2;
	q.operationQueue = [NSOperationQueue mainQueue];
	loop_until(&d2->done);
	printf("queue: %d records, done %d\n", d2->found, d2->done);
	q.operationQueue = nil;
}

static void
changes(ODNode *node, NSString *user)
{
	ODNodeRef n = (__bridge ODNodeRef)node;
	NSString *made = @"auodmade", *group = @"auodgroup";

	O_BOOL("node credentials", [node setCredentialsWithRecordType:nil recordName:user password:@"wrong" error:&er]);
	ODRecord *u = [node recordWithRecordType:kODRecordTypeUsers name:user attributes:nil error:NULL];
	ODRecord *m = nil, *g = nil;
	{
		NSError *er = nil;
		m = [node createRecordWithRecordType:kODRecordTypeUsers name:made attributes:@{kODAttributeTypeUniqueID : @[@"702"]} error:&er];
		say("create", m, er);
		er = nil;
		g = [node createRecordWithRecordType:kODRecordTypeGroups name:group attributes:nil error:&er];
		say("create group", g, er);
		er = nil;
		say("create again", [node createRecordWithRecordType:kODRecordTypeUsers name:made attributes:nil error:&er], er);
	}
	O_BOOL("set value", [m setValue:@"/bin/sh" forAttribute:kODAttributeTypeUserShell error:&er]);
	O_BOOL("set values", [m setValue:@[@"One Two"] forAttribute:kODAttributeTypeFullName error:&er]);
	O_BOOL("add value", [m addValue:@"Three" toAttribute:kODAttributeTypeFullName error:&er]);
	O_BOOL("remove value", [m removeValue:@"Three" fromAttribute:kODAttributeTypeFullName error:&er]);
	O_BOOL("remove values", [m removeValuesForAttribute:kODAttributeTypeUserShell error:&er]);
	O_OBJ("after changes", [m recordDetailsForAttributes:@[kODAttributeTypeFullName, kODAttributeTypeUserShell] error:&er]);
	O_BOOL("synchronize changed", [m synchronizeAndReturnError:&er]);
	O_BOOL("new password", [m changePassword:nil toPassword:@"au-New-1pw" error:&er]);
	O_BOOL("change password", [m changePassword:@"au-New-1pw" toPassword:@"au-New-2pw" error:&er]);
	O_BOOL("verify new", [m verifyPassword:@"au-New-2pw" error:&er]);
	O_BOOL("record credentials", [m setNodeCredentials:made password:@"au-New-2pw" error:&er]);
	O_BOOL("add member", [g addMemberRecord:m error:&er]);
	O_BOOL("is member", [g isMemberRecord:m error:&er]);
	O_BOOL("is member refresh", [g isMemberRecordRefresh:m error:&er]);
	C_BOOL("contains", ODRecordContainsMember((__bridge ODRecordRef)g, (__bridge ODRecordRef)m, &e));
	{
		__block int count = 0, ends = 0;
		[[g enumerateMembersWithOptions:0 returnAttributes:nil usingBlock:^(ODRecord *group_, ODRecord *member, BOOL *stop) {
			if (!member) ends++; else if ([group_.recordName isEqual:@"auodgroup"] && [member.recordName isEqual:@"auodmade"]) count++;
		}] start];
		printf("members: %d ends %d\n", count, ends);
		count = 0;
		[[m enumerateMembershipWithOptions:0 returnAttributes:nil usingBlock:^(ODRecord *group_, ODRecord *member, BOOL *stop) {
			if (!member) ends++; else if ([group_.recordName isEqual:@"auodgroup"] && [member.recordName isEqual:@"auodmade"]) count++;
		}] start];
		printf("member of the group: %d ends %d\n", count, ends);
	}
	O_BOOL("remove member", [g removeMemberRecord:m error:&er]);
	O_BOOL("is member after", [g isMemberRecord:m error:&er]);
	NSDictionary *policy = @{kODPolicyKeyIdentifier : @"au.test", kODPolicyKeyContent : @"policyAttributePassword matches '.{4,}'"};
	O_BOOL("add account policy", [m addAccountPolicy:policy toCategory:kODPolicyCategoryPasswordContent error:&er]);
	O_OBJ("account policies", [m accountPoliciesAndReturnError:&er] ? @"yes" : nil);
	O_BOOL("remove account policy", [m removeAccountPolicy:policy fromCategory:kODPolicyCategoryPasswordContent error:&er]);
	O_BOOL("set account policies", [m setAccountPolicies:@{} error:&er]);
	O_BOOL("set policies", [m setPolicies:@{} error:&er]);
	O_BOOL("set policy", [m setPolicy:@"au" value:@1 error:&er]);
	O_BOOL("remove policy", [m removePolicy:@"au" error:&er]);
	O_BOOL("replace user", [node replaceUserRecord:@"au-none" withRecord:@"au-none2" attributes:@{} password:nil options:0 error:&er]);
	O_BOOL("delete", [m deleteRecordAndReturnError:&er]);
	O_BOOL("delete group", [g deleteRecordAndReturnError:&er]);
	O_BOOL("delete again", [m deleteRecordAndReturnError:&er]);
	(void)u; (void)n;
}

/* the calls that change the node or the machine's policies: run as an unprivileged user, who is refused */
static void
refused(ODNode *node, NSString *user)
{
	NSDictionary *policy = @{kODPolicyKeyIdentifier : @"au.test", kODPolicyKeyContent : @"policyAttributePassword matches '.{4,}'"};

	O_BOOL("node add account policy", [node addAccountPolicy:policy toCategory:kODPolicyCategoryPasswordContent error:&er]);
	O_BOOL("node remove account policy", [node removeAccountPolicy:policy fromCategory:kODPolicyCategoryPasswordContent error:&er]);
	O_BOOL("node set account policies", [node setAccountPolicies:@{} error:&er]);
	O_BOOL("node set policies", [node setPolicies:@{} error:&er]);
	O_BOOL("node set policy", [node setPolicy:@"au" value:@1 error:&er]);
	O_BOOL("node remove policy", [node removePolicy:@"au" error:&er]);
	O_OBJ("create refused", [node createRecordWithRecordType:kODRecordTypeUsers name:@"auodrefused" attributes:nil error:&er]);
	ODRecord *root = [node recordWithRecordType:kODRecordTypeUsers name:@"root" attributes:nil error:NULL];
	O_BOOL("set refused", [root setValue:@"x" forAttribute:kODAttributeTypeFullName error:&er]);
	O_BOOL("delete refused", [root deleteRecordAndReturnError:&er]);
	O_BOOL("kerberos cache", [node setCredentialsUsingKerberosCache:nil error:&er]);
	O_BOOL("bootstrap token", [node setCredentialsWithBootstrapToken:@"au" error:&er]);
	O_BOOL("secure token", [node setCredentialsWithSecureToken:@"00000000-0000-0000-0000-000000000000" password:@"x" error:&er]);
}

int
main(int argc, char **argv)
{
	if (argc < 4) { fprintf(stderr, "odcalls read|query|async|callback|change|refused USER PASSWORD\n"); return 2; }
	setvbuf(stdout, 0, _IONBF, 0);
	alarm(60);	/* a call that never returns ends the run */
	@autoreleasepool {
		NSString *section = @(argv[1]), *user = @(argv[2]);
		NSError *er = nil;
		ODNode *node = [ODNode nodeWithSession:[ODSession defaultSession] name:@"/Local/Default" error:&er];
		ODRecord *rec = [node recordWithRecordType:kODRecordTypeUsers name:user attributes:nil error:&er];
		secret = argv[3];
		if (!node || !rec) { printf("no node or record: %ld\n", (long)[er code]); return 1; }
		if ([section isEqual:@"read"]) reads(node, rec, user);
		else if ([section isEqual:@"query"]) queries(node, user);
		else if ([section isEqual:@"async"]) async_queries(node, user);
		else if ([section isEqual:@"callback"]) callback_query(node, user);
		else if ([section isEqual:@"change"]) changes(node, user);
		else if ([section isEqual:@"refused"]) refused(node, user);
		printf("end of %s\n", argv[1]);
	}
	return 0;
}

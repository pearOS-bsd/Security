/* SPDX-License-Identifier: BSD-2-Clause
 * The C calls of OpenDirectory that pam_opendirectory, passwd and pwpolicy make, printed without addresses.  Built once with the SDK's
 * headers and run with Apple's framework and with ours (tests/test.sh): the lines must be the same.   odcheck [USER PASSWORD] */
#include <CoreFoundation/CoreFoundation.h>
#include <OpenDirectory/OpenDirectory.h>
#include <stdio.h>

static CFErrorRef e;
static long code(void) { long c = e ? (long)CFErrorGetCode(e) : 0; e = 0; return c; }
static const char *s(CFTypeRef v)
{
	static char b[8][1024]; static int n; char *o = b[n = (n + 1) & 7];
	if (!v) return "(null)";
	if (CFGetTypeID(v) == CFDataGetTypeID()) return "(data)";
	if (CFGetTypeID(v) != CFStringGetTypeID() || !CFStringGetCString(v, o, 1024, kCFStringEncodingUTF8)) return "(other)";
	return o;
}
static int cmp(const void *a, const void *b) { return strcmp(s(*(const void **)a), s(*(const void **)b)); }
static void keys(const char *label, CFDictionaryRef d)		/* the sorted keys and, for string values, the first one */
{
	const void *k[64]; CFIndex i, n;
	if (!d) { printf("%s: (null) %ld\n", label, code()); return; }
	n = CFDictionaryGetCount(d); printf("%s: %ld keys, error %ld\n", label, (long)n, code());
	if (n > 64) return;
	CFDictionaryGetKeysAndValues(d, k, 0); qsort(k, n, sizeof(*k), cmp);
	for (i = 0; i < n; i++) {
		CFTypeRef v = CFDictionaryGetValue(d, k[i]);
		if (CFGetTypeID(v) == CFArrayGetTypeID() && CFArrayGetCount(v)) v = CFArrayGetValueAtIndex(v, 0);
		printf("  %s = %s\n", s(k[i]), CFStringCompare(k[i], CFSTR("dsAttrTypeNative:accountPolicyData"), 0) ? s(v) : "-");
	}
}
static void values(const char *label, CFArrayRef a)
{
	CFIndex i;
	printf("%s: %s error %ld", label, a ? "" : "(null)", code());
	for (i = 0; a && i < CFArrayGetCount(a); i++) printf(" [%s]", s(CFArrayGetValueAtIndex(a, i)));
	printf("\n");
}

int
main(int argc, char **argv)
{
	const char *user = argc > 1 ? argv[1] : "root", *pw = argc > 2 ? argv[2] : "x";
	const void *two[2] = { kODAttributeTypeUniqueID, kODAttributeTypeUserShell };
	CFStringRef u = CFStringCreateWithCString(0, user, kCFStringEncodingUTF8), right = CFStringCreateWithCString(0, pw, kCFStringEncodingUTF8);
	ODNodeRef n, local;
	ODRecordRef r;
	ODQueryRef q;
	CFArrayRef a;

	printf("session default: %s\n", kODSessionDefault ? "object" : "NULL");
	n = ODNodeCreateWithName(0, kODSessionDefault, CFSTR("/au-no-such-node"), &e); printf("unknown node: %d error %ld\n", n != 0, code());
	n = ODNodeCreateWithNodeType(0, kODSessionDefault, kODNodeTypeAuthentication, &e); printf("authentication node: %s error %ld\n", s(ODNodeGetName(n)), code());
	local = ODNodeCreateWithName(0, ODSessionCreate(0, 0, &e), CFSTR("/Local/Default"), &e); printf("local node: %s error %ld\n", s(ODNodeGetName(local)), code());
	values("unreachable", ODNodeCopyUnreachableSubnodeNames(n, &e));

	r = ODNodeCopyRecord(n, kODRecordTypeUsers, u, 0, &e); printf("record: %d error %ld\n", r != 0, code());
	if (r) {
		printf("name %s type %s\n", s(ODRecordGetRecordName(r)), s(ODRecordGetRecordType(r)));
		values("uid", ODRecordCopyValues(r, kODAttributeTypeUniqueID, &e));
		keys("details after one value", ODRecordCopyDetails(r, 0, &e));
	}
	r = ODNodeCopyRecord(n, kODRecordTypeUsers, u, CFArrayCreate(0, two, 2, &kCFTypeArrayCallBacks), &e);
	printf("record with attributes: %d error %ld\n", r != 0, code());
	if (r) {
		values("uid", ODRecordCopyValues(r, kODAttributeTypeUniqueID, &e));
		values("shell", ODRecordCopyValues(r, kODAttributeTypeUserShell, &e));
		keys("details", ODRecordCopyDetails(r, 0, &e));
		values("home", ODRecordCopyValues(r, kODAttributeTypeNFSHomeDirectory, &e));
		values("nothing", ODRecordCopyValues(r, CFSTR("dsAttrTypeStandard:Nothing"), &e));
		keys("details", ODRecordCopyDetails(r, 0, &e));
		printf("authentication allowed: %d ", ODRecordAuthenticationAllowed(r, &e)); printf("error %ld\n", code());
		printf("wrong password: %d ", ODRecordVerifyPassword(r, CFSTR("not-the-password"), &e)); printf("error %ld\n", code());
		if (argc > 2) { printf("the password: %d ", ODRecordVerifyPassword(r, right, &e)); printf("error %ld\n", code()); }
		keys("policies", ODRecordCopyPolicies(r, &e));
		keys("effective policies", ODRecordCopyEffectivePolicies(r, &e));
		printf("expires in %lld, within 100: %d\n", (long long)ODRecordSecondsUntilPasswordExpires(r), ODRecordWillPasswordExpire(r, 100));
	}
	r = ODNodeCopyRecord(n, kODRecordTypeUsers, CFSTR("au-no-such-user"), 0, &e); printf("unknown record: %d error %ld\n", r != 0, code());
	q = ODQueryCreateWithNode(0, n, kODRecordTypeUsers, kODAttributeTypeUniqueID, kODMatchEqualTo, CFSTR("0"), kODAttributeTypeRecordName, 0, &e);
	a = q ? ODQueryCopyResults(q, false, &e) : 0;
	printf("query uid 0: %ld error %ld first %s\n", a ? (long)CFArrayGetCount(a) : -1L, code(),
	    a && CFArrayGetCount(a) ? s(ODRecordGetRecordName((ODRecordRef)CFArrayGetValueAtIndex(a, 0))) : "-");
	return 0;
}

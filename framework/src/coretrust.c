// SPDX-License-Identifier: BSD-2-Clause
// CTVerifyAmfiCertificateChain (libCoreTrust, closed; the Mac links it into Security.framework).  The contract is the one of xnu's
// EXTERNAL_HEADERS/CoreTrust/CTEvaluate.h: 0 and the policies the signer's chain meets (0 when none), an error when the CMS or its chain is not
// good.  SecStaticCode uses it for the validation category only; the signature itself is checked by SecStaticCode.  Policies here are the ones
// Apple documents by certificate marker (Developer ID, Mac App Store, developer); the platform ones are decided by SecStaticCode's requirement.
#include <Security/Security.h>
#include <Security/CMSDecoder.h>
#include <CommonCrypto/CommonDigest.h>
#include <stdbool.h>
#include <string.h>

enum { MAC_DEVELOPER = 1 << 4, DEVELOPER_ID = 1 << 5, MAC_APP_STORE = 1 << 6, IPHONE_DEVELOPER = 1 << 7, IPHONE_DISTRIBUTION = 1 << 16 };
static const uint8_t apple_root[CC_SHA1_DIGEST_LENGTH] = { 0x61, 0x1e, 0x5b, 0x66, 0x2c, 0x59, 0x3a, 0x08, 0xff, 0x58, 0xd1, 0x4a, 0xe2, 0x24, 0x52, 0xd1, 0x98, 0xdf, 0x6c, 0x60 };

int CTVerifyAmfiCertificateChain(const uint8_t *cms, size_t len, bool allow_test, uint32_t max_digest, uint64_t *flags) {
	(void)allow_test; (void)max_digest;
	CMSDecoderRef d = NULL;
	CFArrayRef certs = NULL, chain = NULL;
	SecCertificateRef leaf = NULL;
	SecPolicyRef policy = SecPolicyCreateBasicX509();
	SecTrustRef trust = NULL;
	int r = -1;
	if (!cms || !flags || CMSDecoderCreate(&d) || CMSDecoderUpdateMessage(d, cms, len) || CMSDecoderFinalizeMessage(d) ||
	    CMSDecoderCopySignerCert(d, 0, &leaf) || !leaf || CMSDecoderCopyAllCerts(d, &certs) || !certs) goto out;
	CFMutableArrayRef all = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
	CFArrayAppendValue(all, leaf);
	CFArrayAppendArray(all, certs, CFRangeMake(0, CFArrayGetCount(certs)));
	OSStatus s = SecTrustCreateWithCertificates(all, policy, &trust);
	CFRelease(all);
	if (s || !SecTrustEvaluateWithError(trust, NULL) || !(chain = SecTrustCopyCertificateChain(trust))) goto out;
	*flags = 0; r = 0;
	CFDataRef root = SecCertificateCopyData((SecCertificateRef)CFArrayGetValueAtIndex(chain, CFArrayGetCount(chain) - 1));
	uint8_t sha[CC_SHA1_DIGEST_LENGTH];
	CC_SHA1(CFDataGetBytePtr(root), (CC_LONG)CFDataGetLength(root), sha);
	CFRelease(root);
	if (memcmp(sha, apple_root, sizeof(sha))) goto out;
	static const struct { CFStringRef oid; uint64_t flag; } marks[] = {
		{ CFSTR("1.2.840.113635.100.6.1.13"), DEVELOPER_ID }, { CFSTR("1.2.840.113635.100.6.1.9"), MAC_APP_STORE },
		{ CFSTR("1.2.840.113635.100.6.1.12"), MAC_DEVELOPER }, { CFSTR("1.2.840.113635.100.6.1.2"), IPHONE_DEVELOPER },
		{ CFSTR("1.2.840.113635.100.6.1.4"), IPHONE_DISTRIBUTION } };
	CFDictionaryRef values = SecCertificateCopyValues(leaf, NULL, NULL);
	for (size_t i = 0; values && i < sizeof(marks) / sizeof(marks[0]); i++)
		if (CFDictionaryContainsKey(values, marks[i].oid)) *flags |= marks[i].flag;
	if (values) CFRelease(values);
out:
	if (chain) CFRelease(chain);
	if (trust) CFRelease(trust);
	if (policy) CFRelease(policy);
	if (certs) CFRelease(certs);
	if (leaf) CFRelease(leaf);
	if (d) CFRelease(d);
	return r;
}

/* Differential cases of Security.framework: run once with the Mac's framework and once with ours, the two outputs must be equal.
 *   ./diff DATADIR WORKDIR [group ...]      groups: errors cert trust key p12 keychain item code auth cms tls
 *   ./diff DATADIR WORKDIR cms-write | cms-read     (one framework's messages read by the other)
 * Only what does not change from run to run is printed.  BSD-2-Clause. */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <Security/SecureTransport.h>
#include <Security/CMSEncoder.h>
#include <Security/CMSDecoder.h>
#include <arpa/inet.h>
#include <execinfo.h>
#include <signal.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static const char *data_dir, *work_dir;

static void str(const char *label, CFStringRef s)
{
	char b[4096] = "(null)";
	if (s) CFStringGetCString(s, b, sizeof b, kCFStringEncodingUTF8);
	printf("%s: %s\n", label, b);
}

static void st(const char *label, OSStatus s) { printf("%s: %d\n", label, (int)s); fflush(stdout); }

static CFDataRef load(const char *dir, const char *name)
{
	char path[1024];
	snprintf(path, sizeof path, "%s/%s", dir, name);
	FILE *f = fopen(path, "rb");
	if (!f) { printf("cannot open %s\n", name); return NULL; }
	static unsigned char buf[1 << 18];
	size_t n = fread(buf, 1, sizeof buf, f);
	fclose(f);
	return CFDataCreate(NULL, buf, n);
}

static void save(const char *name, CFDataRef d)
{
	char path[1024];
	snprintf(path, sizeof path, "%s/%s", work_dir, name);
	FILE *f = fopen(path, "wb");
	if (f && d) fwrite(CFDataGetBytePtr(d), 1, CFDataGetLength(d), f);
	if (f) fclose(f);
}

static unsigned sum(CFDataRef d)
{
	unsigned h = 2166136261u;
	for (CFIndex i = 0; d && i < CFDataGetLength(d); i++) h = (h ^ CFDataGetBytePtr(d)[i]) * 16777619u;
	return h;
}

static void data(const char *label, CFDataRef d) { if (d) printf("%s: %ld bytes, %08x\n", label, (long)CFDataGetLength(d), sum(d)); else printf("%s: (null)\n", label); }

static void cferror(const char *label, CFErrorRef e)
{
	if (!e) { printf("%s: no error\n", label); return; }
	CFStringRef d = CFErrorGetDomain(e);
	char b[256] = "";
	CFStringGetCString(d, b, sizeof b, kCFStringEncodingUTF8);
	printf("%s: %s %ld\n", label, b, (long)CFErrorGetCode(e));
}

static int cmpstr(const void *a, const void *b) { return strcmp(a, b); }

static void keys_of(const char *label, CFDictionaryRef d)
{
	if (!d) { printf("%s: (null)\n", label); return; }
	static char names[128][96];
	const void *k[128];
	CFIndex n = CFDictionaryGetCount(d);
	if (n > 128) n = 128;
	CFDictionaryGetKeysAndValues(d, k, NULL);
	for (CFIndex i = 0; i < n; i++) {
		names[i][0] = 0;
		if (CFGetTypeID(k[i]) == CFStringGetTypeID()) CFStringGetCString(k[i], names[i], 96, kCFStringEncodingUTF8);
	}
	qsort(names, n, 96, cmpstr);
	printf("%s:", label);
	for (CFIndex i = 0; i < n; i++) printf(" %s", names[i]);
	printf("\n");
}

static CFMutableDictionaryRef dict(void) { return CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks); }
static CFNumberRef num(int v) { return CFNumberCreate(NULL, kCFNumberIntType, &v); }
#define S(x) CFStringCreateWithCString(NULL, x, kCFStringEncodingUTF8)

static SecCertificateRef cert(const char *name)
{
	CFDataRef d = load(data_dir, name);
	return d ? SecCertificateCreateWithData(NULL, d) : NULL;
}

static void t_errors(void)
{
	OSStatus codes[] = { 0, -4, -50, -108, -128, -25291, -25293, -25299, -25300, -25308, -26275, -34018, -67061, -67062, -9807, -60005, -2147415840 };
	for (unsigned i = 0; i < sizeof codes / sizeof *codes; i++) {
		CFStringRef s = SecCopyErrorMessageString(codes[i], NULL);
		printf("%d ", (int)codes[i]);
		str("message", s);
	}
	printf("types: %d %d %d\n", SecCertificateGetTypeID() != 0, SecKeyGetTypeID() != 0, SecTrustGetTypeID() != 0);
}

static void t_cert(void)
{
	const char *names[] = { "ca.der", "leaf.der" };
	for (int i = 0; i < 2; i++) {
		SecCertificateRef c = cert(names[i]);
		if (!c) { printf("%s: no certificate\n", names[i]); continue; }
		str("summary", SecCertificateCopySubjectSummary(c));
		CFStringRef cn = NULL;
		st("common name", SecCertificateCopyCommonName(c, &cn)); str("cn", cn);
		CFArrayRef mails = NULL;
		st("emails", SecCertificateCopyEmailAddresses(c, &mails));
		printf("email count: %ld\n", mails ? (long)CFArrayGetCount(mails) : -1);
		data("serial", SecCertificateCopySerialNumberData(c, NULL));
		data("subject", SecCertificateCopyNormalizedSubjectSequence(c));
		data("issuer", SecCertificateCopyNormalizedIssuerSequence(c));
		CFDictionaryRef v = SecCertificateCopyValues(c, NULL, NULL);
		keys_of("values", v);
		SecKeyRef k = SecCertificateCopyKey(c);
		printf("key: %d block %zu\n", k != NULL, k ? SecKeyGetBlockSize(k) : 0);
	}
}

static void evaluate(const char *label, CFArrayRef certs, SecPolicyRef policy, SecCertificateRef anchor, double when)
{
	SecTrustRef t = NULL;
	printf("-- %s\n", label);
	st("create", SecTrustCreateWithCertificates(certs, policy, &t));
	if (!t) return;
	if (anchor) {
		CFArrayRef a = CFArrayCreate(NULL, (const void **)&anchor, 1, &kCFTypeArrayCallBacks);
		st("anchors", SecTrustSetAnchorCertificates(t, a));
		st("only", SecTrustSetAnchorCertificatesOnly(t, true));
	}
	SecTrustSetNetworkFetchAllowed(t, false);
	if (when) { CFDateRef d = CFDateCreate(NULL, when); SecTrustSetVerifyDate(t, d); }
	CFErrorRef e = NULL;
	printf("trusted: %d\n", SecTrustEvaluateWithError(t, &e));
	cferror("why", e);
	SecTrustResultType r = 0;
	st("result", SecTrustGetTrustResult(t, &r));
	printf("trust result: %u chain: %ld\n", (unsigned)r, (long)SecTrustGetCertificateCount(t));
}

static void t_trust(void)
{
	SecCertificateRef ca = cert("ca.der"), leaf = cert("leaf.der");
	if (!ca || !leaf) return;
	const void *chain[] = { leaf, ca };
	CFArrayRef certs = CFArrayCreate(NULL, chain, 2, &kCFTypeArrayCallBacks);
	evaluate("basic, anchored", certs, SecPolicyCreateBasicX509(), ca, 0);
	evaluate("basic, no anchor", certs, SecPolicyCreateBasicX509(), NULL, 0);
	evaluate("ssl localhost", certs, SecPolicyCreateSSL(true, CFSTR("localhost")), ca, 0);
	evaluate("ssl wrong name", certs, SecPolicyCreateSSL(true, CFSTR("example.invalid")), ca, 0);
	evaluate("expired", certs, SecPolicyCreateBasicX509(), ca, 3000000000.0);
}

static void key_cases(const char *label, CFStringRef type, int bits, CFStringRef sigalg, CFStringRef encalg)
{
	CFMutableDictionaryRef a = dict();
	CFDictionarySetValue(a, kSecAttrKeyType, type);
	CFDictionarySetValue(a, kSecAttrKeySizeInBits, num(bits));
	CFErrorRef e = NULL;
	SecKeyRef k = SecKeyCreateRandomKey(a, &e);
	printf("-- %s\nkey: %d\n", label, k != NULL);
	cferror("create", e);
	if (!k) return;
	SecKeyRef pub = SecKeyCopyPublicKey(k);
	printf("block: %zu\n", SecKeyGetBlockSize(k));
	keys_of("attributes", SecKeyCopyAttributes(k));
	CFDataRef x = SecKeyCopyExternalRepresentation(pub, NULL);
	printf("public bytes: %ld\n", x ? (long)CFDataGetLength(x) : -1);
	CFDataRef msg = CFDataCreate(NULL, (const UInt8 *)"0123456789abcdef", 16);
	CFDataRef sig = SecKeyCreateSignature(k, sigalg, msg, &e);
	printf("signed: %d verifies: %d\n", sig != NULL, sig && SecKeyVerifySignature(pub, sigalg, msg, sig, NULL));
	CFDataRef other = CFDataCreate(NULL, (const UInt8 *)"0123456789abcdeF", 16);
	e = NULL;
	printf("other verifies: %d\n", sig && SecKeyVerifySignature(pub, sigalg, other, sig, &e));
	cferror("verify", e);
	CFDataRef enc = SecKeyCreateEncryptedData(pub, encalg, msg, NULL);
	CFDataRef dec = enc ? SecKeyCreateDecryptedData(k, encalg, enc, NULL) : NULL;
	printf("encrypted: %ld roundtrip: %d\n", enc ? (long)CFDataGetLength(enc) : -1, dec && CFEqual(dec, msg));
}

static void t_key(void)
{
	key_cases("RSA 2048", kSecAttrKeyTypeRSA, 2048, kSecKeyAlgorithmRSASignatureMessagePSSSHA256, kSecKeyAlgorithmRSAEncryptionOAEPSHA256);
	key_cases("EC 256", kSecAttrKeyTypeECSECPrimeRandom, 256, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM);
	key_cases("EC 384", kSecAttrKeyTypeECSECPrimeRandom, 384, kSecKeyAlgorithmECDSASignatureMessageX962SHA384, kSecKeyAlgorithmECIESEncryptionStandardX963SHA384AESGCM);
}

static void t_p12(void)
{
	const char *names[] = { "legacy.p12", "pbes2.p12" }, *pass[] = { "pear", "wrong" };
	for (int i = 0; i < 2; i++)
		for (int j = 0; j < 2; j++) {
			CFDataRef d = load(data_dir, names[i]);
			CFMutableDictionaryRef o = dict();
			CFDictionarySetValue(o, kSecImportExportPassphrase, S(pass[j]));
			CFDictionarySetValue(o, kSecImportToMemoryOnly, kCFBooleanTrue);
			CFArrayRef items = NULL;
			printf("-- %s %s\n", names[i], pass[j]);
			st("import", d ? SecPKCS12Import(d, o, &items) : -1);
			if (!items || !CFArrayGetCount(items)) continue;
			CFDictionaryRef it = CFArrayGetValueAtIndex(items, 0);
			keys_of("item", it);
			SecIdentityRef id = (SecIdentityRef)CFDictionaryGetValue(it, kSecImportItemIdentity);
			if (id) {
				SecCertificateRef c = NULL;
				SecKeyRef k = NULL;
				st("certificate", SecIdentityCopyCertificate(id, &c));
				if (c) str("summary", SecCertificateCopySubjectSummary(c));
				st("private key", SecIdentityCopyPrivateKey(id, &k));
			}
		}
}

/* the file keychain: a keychain of our own, so that nothing of the user's is touched */
static void t_keychain(void)
{
	char path[1024];
	snprintf(path, sizeof path, "%s/diff-%d.keychain", work_dir, (int)getpid());
	SecKeychainRef kc = NULL;
	st("create", SecKeychainCreate(path, 4, "pear", false, NULL, &kc));
	if (!kc) return;
	SecKeychainStatus status = 0;
	st("status", SecKeychainGetStatus(kc, &status));
	printf("unlocked: %d\n", (status & kSecUnlockStateStatus) != 0);
	SecKeychainItemRef item = NULL;
	st("add", SecKeychainAddGenericPassword(kc, 7, "diffsvc", 4, "user", 6, "secret", &item));
	st("add again", SecKeychainAddGenericPassword(kc, 7, "diffsvc", 4, "user", 6, "secret", NULL));
	UInt32 len = 0;
	void *pw = NULL;
	st("find", SecKeychainFindGenericPassword(kc, 7, "diffsvc", 4, "user", &len, &pw, NULL));
	printf("password: %.*s\n", (int)len, pw ? (char *)pw : "");
	st("find missing", SecKeychainFindGenericPassword(kc, 7, "diffsvX", 4, "user", &len, &pw, NULL));
	st("lock", SecKeychainLock(kc));
	st("unlock bad", SecKeychainUnlock(kc, 3, "bad", true));
	st("unlock", SecKeychainUnlock(kc, 4, "pear", true));

	CFArrayRef list = CFArrayCreate(NULL, (const void **)&kc, 1, &kCFTypeArrayCallBacks);
	CFMutableDictionaryRef add = dict(), q = dict(), up = dict();
	CFDictionarySetValue(add, kSecClass, kSecClassGenericPassword);
	CFDictionarySetValue(add, kSecAttrService, CFSTR("itemsvc"));
	CFDictionarySetValue(add, kSecAttrAccount, CFSTR("who"));
	CFDictionarySetValue(add, kSecValueData, CFDataCreate(NULL, (const UInt8 *)"v1", 2));
	CFDictionarySetValue(add, kSecUseKeychain, kc);
	st("SecItemAdd", SecItemAdd(add, NULL));
	st("SecItemAdd again", SecItemAdd(add, NULL));
	CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
	CFDictionarySetValue(q, kSecAttrService, CFSTR("itemsvc"));
	CFDictionarySetValue(q, kSecMatchSearchList, list);
	CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
	CFDictionarySetValue(q, kSecReturnAttributes, kCFBooleanTrue);
	CFTypeRef out = NULL;
	st("SecItemCopyMatching", SecItemCopyMatching(q, &out));
	if (out) {
		keys_of("attributes", out);
		data("value", CFDictionaryGetValue(out, kSecValueData));
	}
	CFDictionaryRemoveValue(q, kSecReturnData);
	CFDictionaryRemoveValue(q, kSecReturnAttributes);
	CFDictionarySetValue(up, kSecValueData, CFDataCreate(NULL, (const UInt8 *)"v2", 2));
	st("SecItemUpdate", SecItemUpdate(q, up));
	CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
	out = NULL;
	st("copy updated", SecItemCopyMatching(q, &out));
	if (out) data("value", out);
	CFDictionaryRemoveValue(q, kSecReturnData);
	st("SecItemDelete", SecItemDelete(q));
	st("copy deleted", SecItemCopyMatching(q, &out));
	st("delete keychain", SecKeychainDelete(kc));
}

/* the data protection keychain (securityd) */
static void t_item(void)
{
	CFMutableDictionaryRef add = dict(), q = dict();
	CFDictionarySetValue(add, kSecClass, kSecClassGenericPassword);
	CFDictionarySetValue(add, kSecAttrService, CFSTR("pear.diff.dp"));
	CFDictionarySetValue(add, kSecAttrAccount, CFSTR("who"));
	CFDictionarySetValue(add, kSecValueData, CFDataCreate(NULL, (const UInt8 *)"v", 1));
	CFDictionarySetValue(add, kSecUseDataProtectionKeychain, kCFBooleanTrue);
	st("add", SecItemAdd(add, NULL));
	CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
	CFDictionarySetValue(q, kSecAttrService, CFSTR("pear.diff.dp"));
	CFDictionarySetValue(q, kSecUseDataProtectionKeychain, kCFBooleanTrue);
	CFDictionarySetValue(q, kSecReturnAttributes, kCFBooleanTrue);
	CFTypeRef out = NULL;
	st("copy", SecItemCopyMatching(q, &out));
	if (out) keys_of("attributes", out);
	CFDictionaryRemoveValue(q, kSecReturnAttributes);
	st("delete", SecItemDelete(q));
	st("bad class", SecItemCopyMatching(dict(), &out));
}

static void static_code(const char *path)
{
	CFURLRef u = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)path, strlen(path), false);
	SecStaticCodeRef code = NULL;
	printf("-- %s\n", path);
	st("create", SecStaticCodeCreateWithPath(u, kSecCSDefaultFlags, &code));
	if (!code) return;
	st("validity", SecStaticCodeCheckValidity(code, kSecCSDefaultFlags, NULL));
	CFDictionaryRef info = NULL;
	st("information", SecCodeCopySigningInformation(code, kSecCSSigningInformation | kSecCSRequirementInformation, &info));
	if (info) {
		keys_of("keys", info);
		str("identifier", CFDictionaryGetValue(info, kSecCodeInfoIdentifier));
		data("unique", CFDictionaryGetValue(info, kSecCodeInfoUnique));
	}
	SecRequirementRef req = NULL;
	st("designated", SecCodeCopyDesignatedRequirement(code, kSecCSDefaultFlags, &req));
	CFStringRef text = NULL;
	if (req) st("text", SecRequirementCopyString(req, kSecCSDefaultFlags, &text));
	str("requirement", text);
	const char *tries[] = { "anchor apple", "identifier \"com.apple.ls\"", "anchor apple generic" };
	for (int i = 0; i < 3; i++) {
		SecRequirementRef r = NULL;
		SecRequirementCreateWithString(S(tries[i]), kSecCSDefaultFlags, &r);
		printf("%s ", tries[i]);
		st("satisfied", r ? SecStaticCodeCheckValidity(code, kSecCSDefaultFlags, r) : -1);
	}
}

static void t_code(void)
{
	static_code("/bin/ls");
	static_code("/usr/bin/true");
	static_code("/etc/hosts");
	static_code("/nonexistent");
	SecRequirementRef r = NULL;
	st("bad requirement", SecRequirementCreateWithString(CFSTR("anchor banana"), kSecCSDefaultFlags, &r));
	SecCodeRef self = NULL;
	st("self", SecCodeCopySelf(kSecCSDefaultFlags, &self));
	if (self) st("self validity", SecCodeCheckValidity(self, kSecCSDefaultFlags, NULL));
}

static void t_auth(void)
{
	AuthorizationRef a = NULL;
	st("create", AuthorizationCreate(NULL, NULL, kAuthorizationFlagDefaults, &a));
	if (!a) return;
	const char *rights[] = { "system.privilege.admin", "system.preferences", "pear.no.such.right", "com.apple.security.sudo" };
	for (int i = 0; i < 4; i++) {
		AuthorizationItem item = { rights[i], 0, NULL, 0 };
		AuthorizationRights rs = { 1, &item };
		printf("%s ", rights[i]);
		st("no interaction", AuthorizationCopyRights(a, &rs, NULL, kAuthorizationFlagExtendRights, NULL));
	}
	AuthorizationExternalForm form;
	st("external", AuthorizationMakeExternalForm(a, &form));
	AuthorizationRef b = NULL;
	st("from external", AuthorizationCreateFromExternalForm(&form, &b));
	st("free", AuthorizationFree(a, kAuthorizationFlagDefaults));
	CFDictionaryRef d = NULL;
	st("right get", AuthorizationRightGet("system.preferences", &d));
	if (d) keys_of("right", d);
}

static void decode(const char *label, CFDataRef msg)
{
	CMSDecoderRef d = NULL;
	printf("-- %s\n", label);
	if (!msg) return;
	st("decoder", CMSDecoderCreate(&d));
	if (!d) return;
	st("update", CMSDecoderUpdateMessage(d, CFDataGetBytePtr(msg), CFDataGetLength(msg)));
	st("finalize", CMSDecoderFinalizeMessage(d));
	size_t signers = 0;
	Boolean encrypted = false;
	st("signers", CMSDecoderGetNumSigners(d, &signers));
	st("is encrypted", CMSDecoderIsContentEncrypted(d, &encrypted));
	printf("signers: %zu encrypted: %d\n", signers, encrypted);
	CFDataRef content = NULL;
	st("content", CMSDecoderCopyContent(d, &content));
	data("content", content);
	if (signers) {
		CMSSignerStatus s = 0;
		OSStatus verify = 0;
		SecTrustRef t = NULL;
		st("signer status", CMSDecoderCopySignerStatus(d, 0, SecPolicyCreateBasicX509(), false, &s, &t, &verify));
		printf("status: %u certificate verify: %d\n", (unsigned)s, (int)verify);
		CFStringRef mail = NULL;
		st("email", CMSDecoderCopySignerEmailAddress(d, 0, &mail));
		str("signer", mail);
	}
}

static SecIdentityRef identity(void)
{
	CFDataRef d = load(data_dir, "legacy.p12");
	CFMutableDictionaryRef o = dict();
	CFDictionarySetValue(o, kSecImportExportPassphrase, CFSTR("pear"));
	CFDictionarySetValue(o, kSecImportToMemoryOnly, kCFBooleanTrue);
	CFArrayRef items = NULL;
	if (!d || SecPKCS12Import(d, o, &items) || !items || !CFArrayGetCount(items)) return NULL;
	return (SecIdentityRef)CFDictionaryGetValue(CFArrayGetValueAtIndex(items, 0), kSecImportItemIdentity);
}

static void t_cms(int write, int read)
{
	CFDataRef text = CFDataCreate(NULL, (const UInt8 *)"a message of the differential test\n", 35);
	if (!write && !read) {
		decode("openssl signed", load(data_dir, "openssl-signed.der"));
		decode("openssl enveloped, no key", load(data_dir, "openssl-env.der"));
		decode("garbage", text);
		write = read = 1;
	}
	if (write) {
		SecIdentityRef id = identity();
		SecCertificateRef leaf = cert("leaf.der");
		CFDataRef out = NULL;
		printf("-- sign\nidentity: %d\n", id != NULL);
		if (id) st("sign", CMSEncodeContent(id, NULL, NULL, false, kCMSAttrNone, CFDataGetBytePtr(text), CFDataGetLength(text), &out));
		printf("made: %d\n", out != NULL);
		if (out) save("signed.der", out);
		out = NULL;
		if (leaf) st("encrypt", CMSEncodeContent(NULL, leaf, NULL, false, kCMSAttrNone, CFDataGetBytePtr(text), CFDataGetLength(text), &out));
		printf("made: %d\n", out != NULL);
		if (out) save("enveloped.der", out);
		out = NULL;
		if (leaf) st("certificates only", CMSEncodeContent(NULL, NULL, leaf, false, kCMSAttrNone, NULL, 0, &out));
		if (out) save("certs.der", out);
	}
	if (read) {
		decode("signed", load(work_dir, "signed.der"));
		decode("enveloped, no key", load(work_dir, "enveloped.der"));
		decode("certificates only", load(work_dir, "certs.der"));
	}
}

static OSStatus sock_read(SSLConnectionRef c, void *buf, size_t *len)
{
	size_t want = *len, got = 0;
	while (got < want) {
		ssize_t n = read((int)(long)c, (char *)buf + got, want - got);
		if (n <= 0) { *len = got; return errSSLClosedGraceful; }
		got += n;
	}
	return 0;
}

static OSStatus sock_write(SSLConnectionRef c, const void *buf, size_t *len)
{
	ssize_t n = write((int)(long)c, buf, *len);
	if (n < 0) return errSSLClosedAbort;
	*len = n;
	return 0;
}

/* against "openssl s_server -www" with leaf.pem on PEAR_TLS_PORT */
static void t_tls(void)
{
	const char *port = getenv("PEAR_TLS_PORT");
	if (!port) { printf("no server\n"); return; }
	const char *peers[] = { "localhost", "example.invalid" };
	for (int i = 0; i < 2; i++) {
		int fd = socket(AF_INET, SOCK_STREAM, 0);
		struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(atoi(port)) };
		sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		printf("-- peer %s\n", peers[i]);
		if (connect(fd, (struct sockaddr *)&sa, sizeof sa)) { printf("cannot connect\n"); close(fd); continue; }
		SSLContextRef ctx = SSLCreateContext(NULL, kSSLClientSide, kSSLStreamType);
		st("io", SSLSetIOFuncs(ctx, sock_read, sock_write));
		st("connection", SSLSetConnection(ctx, (SSLConnectionRef)(long)fd));
		st("name", SSLSetPeerDomainName(ctx, peers[i], strlen(peers[i])));
		st("min", SSLSetProtocolVersionMin(ctx, kTLSProtocol12));
		st("break", SSLSetSessionOption(ctx, kSSLSessionOptionBreakOnServerAuth, true));
		OSStatus r;
		do r = SSLHandshake(ctx); while (r == errSSLWouldBlock);
		st("handshake", r);
		if (r == errSSLServerAuthCompleted) {
			SecTrustRef t = NULL;
			st("peer trust", SSLCopyPeerTrust(ctx, &t));
			SecCertificateRef ca = cert("ca.der");
			if (t && ca) {
				SecTrustSetAnchorCertificates(t, CFArrayCreate(NULL, (const void **)&ca, 1, &kCFTypeArrayCallBacks));
				SecTrustSetNetworkFetchAllowed(t, false);
				printf("trusted: %d\n", SecTrustEvaluateWithError(t, NULL));
			}
			do r = SSLHandshake(ctx); while (r == errSSLWouldBlock);
			st("handshake", r);
		}
		SSLProtocol p = 0;
		SSLCipherSuite cs = 0;
		SSLGetNegotiatedProtocolVersion(ctx, &p);
		SSLGetNegotiatedCipher(ctx, &cs);
		printf("protocol: %d cipher: %04x\n", (int)p, (unsigned)cs);
		if (!r) {
			const char *get = "GET / HTTP/1.0\r\n\r\n";
			size_t n = 0;
			st("write", SSLWrite(ctx, get, strlen(get), &n));
			char buf[16] = "";
			st("read", SSLRead(ctx, buf, 15, &n));
			printf("reply: %.15s\n", buf);
		}
		SSLClose(ctx);
		CFRelease(ctx);
		close(fd);
	}
}

/* where a crash was, for runs on a system without crash reports */
static void crashed(int sig)
{
	void *frames[64];
	int n = backtrace(frames, 64);
	backtrace_symbols_fd(frames, n, 2);
	_exit(128 + sig);
}

int main(int argc, char **argv)
{
	signal(SIGSEGV, crashed);
	signal(SIGBUS, crashed);
	if (argc < 4) { fprintf(stderr, "usage: diff DATADIR WORKDIR group...\n"); return 2; }
	data_dir = argv[1];
	work_dir = argv[2];
	setvbuf(stdout, NULL, _IOLBF, 0);
	for (int i = 3; i < argc; i++) {
		const char *g = argv[i];
		printf("=== %s\n", g);
		if (!strcmp(g, "errors")) t_errors();
		else if (!strcmp(g, "cert")) t_cert();
		else if (!strcmp(g, "trust")) t_trust();
		else if (!strcmp(g, "key")) t_key();
		else if (!strcmp(g, "p12")) t_p12();
		else if (!strcmp(g, "keychain")) t_keychain();
		else if (!strcmp(g, "item")) t_item();
		else if (!strcmp(g, "code")) t_code();
		else if (!strcmp(g, "auth")) t_auth();
		else if (!strcmp(g, "cms")) t_cms(0, 0);
		else if (!strcmp(g, "cms-write")) t_cms(1, 0);
		else if (!strcmp(g, "cms-read")) t_cms(0, 1);
		else if (!strcmp(g, "tls")) t_tls();
	}
	return 0;
}

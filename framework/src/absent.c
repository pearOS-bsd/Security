/* Entry points whose implementation Apple does not publish (MessageSecurity, CoreTrust's certificate compression, CryptoTokenKit's login helper),
 * or whose published source needs SPI this system does not have (app translocation).  Each one answers "not available" so that the framework loads
 * and its callers take their failure path; none of them counts as implemented.  docs/development/SECURITY-FRAMEWORK.md lists them.  BSD-2-Clause. */
#include <CoreFoundation/CoreFoundation.h>
#include <MacTypes.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

#define ABSENT (-4)	/* errSecUnimplemented */

/* MessageSecurity: not used, so SecCMS takes the libsecurity_smime path (SecCMS.c falls back when the shim fails). */
bool useMessageSecurityEnabled(void) { return false; }
CFArrayRef MS_SecCMSCertificatesOnlyMessageCopyCertificates(CFDataRef message) { (void)message; return NULL; }
OSStatus MS_SecCMSVerifySignedData_internal(CFDataRef m, CFDataRef d, CFTypeRef p, void *t, CFArrayRef c, CFDataRef *a, CFDictionaryRef *s)
{ (void)m; (void)d; (void)p; (void)t; (void)c; (void)a; (void)s; return ABSENT; }
OSStatus MS_SecCMSDecodeSignedData(CFDataRef m, CFDataRef *a, CFDictionaryRef *s) { (void)m; (void)a; (void)s; return ABSENT; }
OSStatus MS_SecCMSDecryptEnvelopedData(CFDataRef m, CFMutableDataRef d, void *r) { (void)m; (void)d; (void)r; return ABSENT; }

/* CoreTrust compressed certificates (MFi). */
int CTCompressComputeBufferSize(const uint8_t *in, size_t len, size_t *out) { (void)in; (void)len; (void)out; return ABSENT; }
int CTCompress(const uint8_t *in, size_t len, uint8_t *out, size_t outlen) { (void)in; (void)len; (void)out; (void)outlen; return ABSENT; }
int CTDecompressComputeBufferSize(const uint8_t *in, size_t len, size_t *out) { (void)in; (void)len; (void)out; return ABSENT; }
int CTDecompress(const uint8_t *in, size_t len, uint8_t *out, size_t outlen) { (void)in; (void)len; (void)out; (void)outlen; return ABSENT; }

/* Smart card login (TokenLogin.mm needs AppleKeyStore's smart card calls). */
OSStatus TokenLoginGetContext(const void *d, UInt32 l, CFDictionaryRef *c) { (void)d; (void)l; (void)c; return ABSENT; }
OSStatus TokenLoginGetLoginData(CFDictionaryRef c, CFDictionaryRef *l) { (void)c; (void)l; return ABSENT; }
OSStatus TokenLoginCreateLoginData(CFStringRef t, CFDataRef h, CFDataRef w, CFDataRef u, CFDataRef s) { (void)t; (void)h; (void)w; (void)u; (void)s; return ABSENT; }
OSStatus TokenLoginUpdateUnlockData(CFDictionaryRef c, CFStringRef p) { (void)c; (void)p; return ABSENT; }
OSStatus TokenLoginDeleteUnlockData(CFDataRef h) { (void)h; return ABSENT; }
OSStatus TokenLoginGetUnlockKey(CFDictionaryRef c, CFDataRef *k) { (void)c; (void)k; return ABSENT; }
OSStatus TokenLoginGetScBlob(CFDataRef h, CFStringRef t, CFStringRef p, CFDataRef *b) { (void)h; (void)t; (void)p; (void)b; return ABSENT; }
OSStatus TokenLoginUnlockKeybag(CFDictionaryRef c, CFDictionaryRef l) { (void)c; (void)l; return ABSENT; }
CFStringRef TokenLoginCopyKcPwd(CFDictionaryRef c) { (void)c; return NULL; }
OSStatus TKAddSecureToken(CFStringRef u, CFStringRef p, CFStringRef t, CFDataRef h) { (void)u; (void)p; (void)t; (void)h; return ABSENT; }
OSStatus TKSmartCardSecureTokenStatus(CFStringRef u, bool *needed, void *x, bool *valid) { (void)u; (void)needed; (void)x; (void)valid; return ABSENT; }

/* App translocation: nothing is translocated on this system, so every URL is its own original. */
static void no_error(CFErrorRef *error) { if (error) *error = CFErrorCreate(NULL, kCFErrorDomainPOSIX, ENOTSUP, NULL); }
Boolean SecTranslocateStartListening(CFErrorRef *error) { no_error(error); return false; }
Boolean SecTranslocateStartListeningWithOptions(CFDictionaryRef options, CFErrorRef *error) { (void)options; no_error(error); return false; }
void SecTranslocateAppLaunchCheckin(pid_t pid) { (void)pid; }
CFURLRef SecTranslocateCreateSecureDirectoryForURL(CFURLRef path, CFURLRef destination, CFErrorRef *error)
{ (void)destination; (void)error; return path ? (CFURLRef)CFRetain(path) : NULL; }
Boolean SecTranslocateDeleteSecureDirectory(CFURLRef path, CFErrorRef *error) { (void)path; no_error(error); return false; }
CFURLRef SecTranslocateCreateGeneric(CFURLRef path, CFURLRef destination, CFErrorRef *error) { (void)path; (void)destination; no_error(error); return NULL; }
Boolean SecTranslocateURLShouldRunTranslocated(CFURLRef path, bool *should, CFErrorRef *error)
{ (void)error; if (!path || !should) return false; *should = false; return true; }
Boolean SecTranslocateIsTranslocatedURL(CFURLRef path, bool *is, CFErrorRef *error)
{ (void)error; if (!path || !is) return false; *is = false; return true; }
CFURLRef SecTranslocateCreateOriginalPathForURL(CFURLRef path, CFErrorRef *error) { (void)error; return path ? (CFURLRef)CFRetain(path) : NULL; }

/* Diffie-Hellman (SecDH.c uses corecrypto's inline ccdh layout, not written here) and the server encryption of SecServerEncryptionSupport.c
 * (corecrypto's ccecies layout): both are published source that does not build yet. */
OSStatus SecDHCreate(uint32_t g, const uint8_t *p, size_t plen, uint32_t l, const uint8_t *r, size_t rlen, void **dh)
{ (void)g; (void)p; (void)plen; (void)l; (void)r; (void)rlen; if (dh) *dh = NULL; return ABSENT; }
OSStatus SecDHGenerateKeypair(void *dh, uint8_t *pub, size_t *len) { (void)dh; (void)pub; (void)len; return ABSENT; }
OSStatus SecDHComputeKey(void *dh, const uint8_t *pub, size_t plen, uint8_t *key, size_t *klen) { (void)dh; (void)pub; (void)plen; (void)key; (void)klen; return ABSENT; }
void SecDHDestroy(void *dh) { (void)dh; }
CFDataRef SecCopyEncryptedToServer(void *trust, CFDataRef data, CFErrorRef *error)
{ (void)trust; (void)data; if (error) *error = CFErrorCreate(NULL, kCFErrorDomainOSStatus, ABSENT, NULL); return NULL; }

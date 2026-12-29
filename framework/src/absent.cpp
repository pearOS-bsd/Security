/* As absent.c, for the C++ side of code signing: lightweight code requirements (LWCRHelper.mm needs AMFI's TLE library) and remote signing
 * (remotesigner.mm needs MessageSecurity).  Every check fails closed.  BSD-2-Clause. */
#include "LWCRHelper.h"
#include "remotesigner.h"
#include <Security/SecBase.h>
#include <security_utilities/errors.h>

extern "C" {
extern const uint8_t platformReqData[] = { 0 };
extern const size_t platformReqDataLen = 0;
CFDictionaryRef copyDefaultDesignatedLWCRMaker(unsigned int, const char *, const char *, CFArrayRef) { return NULL; }
OSStatus validateLightweightCodeRequirementData(CFDataRef) { return errSecUnimplemented; }
bool evaluateLightweightCodeRequirement(const Security::CodeSigning::Requirement::Context &, CFDataRef) { return false; }
void evaluateLightweightCodeRequirementInKernel(audit_token_t, CFDataRef) { Security::MacOSError::throwMe(errSecUnimplemented); }
}

namespace Security {
namespace CodeSigning {
OSStatus doRemoteSigning(const CodeDirectory *, CFDictionaryRef, CFArrayRef, CFAbsoluteTime, CFArrayRef, SecCodeRemoteSignHandler, CFDataRef *)
{
	return errSecUnimplemented;
}
}
}

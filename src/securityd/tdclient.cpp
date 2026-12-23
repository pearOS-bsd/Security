// SPDX-License-Identifier: BSD-2-Clause
// The tokend client of securityd.  Apple's libsecurity_tokend_client is not in the open source (see securityd/compat/security_tokend_client/tdclient.h).
// A call that needs a tokend answers "function not available".  No tokend bundle exists on macOS 26 (Security/tokend is empty), so securityd never
// reaches this code there either: the token cache finds no candidate and no TokenDaemon is made.
#include <security_tokend_client/tdclient.h>
#include <security_utilities/errors.h>
#include <Security/cssmerr.h>

namespace Security { namespace Tokend {
[[noreturn]] void notAvailable()
{
	CssmError::throwMe(CSSM_ERRCODE_FUNCTION_NOT_IMPLEMENTED);
}
} }

/* <ctkloginhelper.h> (CryptoTokenKit's login helper, private): the two calls of the file keychain's smart card unlock, from their call sites. */
#pragma once
#include <CoreFoundation/CoreFoundation.h>
#include <MacTypes.h>
__BEGIN_DECLS
OSStatus TKAddSecureToken(CFStringRef user, CFStringRef password, CFStringRef tokenID, CFDataRef wrapPubKeyHash);
OSStatus TKSmartCardSecureTokenStatus(CFStringRef user, bool *kekNeeded, void *unused, bool *kekValid);
__END_DECLS

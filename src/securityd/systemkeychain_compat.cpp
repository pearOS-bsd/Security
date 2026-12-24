/* systemkeychain -T (a system keychain protected by a smart card) asks TokenIDHelper.cpp, which is CryptoTokenKit code; pearOS has no CryptoTokenKit, so there is
 * no key on a token.  SPDX-License-Identifier: BSD-2-Clause */
#include "TokenIDHelper.h"
#include <Security/SecBase.h>
extern "C" int findFirstEncryptionPublicKeyOnToken(SecKeyRef *publicKey, SecKeychainRef *keychainRef, CFDataRef *label) {
	if (publicKey) *publicKey = 0;
	if (keychainRef) *keychainRef = 0;
	if (label) *label = 0;
	return errSecItemNotFound;
}

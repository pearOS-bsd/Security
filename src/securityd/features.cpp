// SPDX-License-Identifier: BSD-2-Clause
// Feature flags of the Security domain that the closed part of Security.framework answers.
// macOS 26.7.2 (/System/Library/FeatureFlags/Domain/Security.plist): ProtectLoginKeychainWithDP is "FeatureComplete", i.e. on.  It protects the login
// keychain with a key that the user keybag (AppleKeyStore) derives.  pearOS has no AppleKeyStore keybag for the login keychain yet, so here it is off:
// the login keychain is protected by its password only, as before macOS 11.  (Deviation from macOS, kept until the key store exists.)
extern "C" bool _SecProtectLoginKeychainWithDP(void) { return false; }

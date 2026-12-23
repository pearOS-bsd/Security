// SPDX-License-Identifier: BSD-2-Clause
// Feature flags of the Security domain that the closed part of Security.framework answers.
// _SecProtectLoginKeychainWithDP (Security.framework, closed part): the flag Security / ProtectLoginKeychainWithDP.  macOS 26.7.2 has it as "FeatureComplete"
// (/System/Library/FeatureFlags/Domain/Security.plist), and the file /var/db/SystemKeys/<hex salt> (32 random bytes made by securityd's derivedentropy.cpp)
// exists on the Mac for each login keychain, so the function answers true there: the login keychain is protected by the keychain password mixed with that
// secret (HMAC-SHA256), not by the password alone.  Same here: the answer comes from the flag files (os_feature_enabled reads them, macdeps feature-flags.sh puts
// the Mac's in the image), so the client side of the framework (SSDatabase, StorageManager) and this securityd always agree.
extern "C" bool _os_feature_enabled_impl(const char *domain, const char *feature);
extern "C" bool _SecProtectLoginKeychainWithDP(void) { return _os_feature_enabled_impl("Security", "ProtectLoginKeychainWithDP"); }

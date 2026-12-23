#pragma once
#include <stdbool.h>
#include <string.h>
/* Feature flags: off, except the ones that the Mac has on and that change an answer of secd.  The Mac's value is in its own file, /System/Library/FeatureFlags/Domain/<domain>.plist
 * (read on the lab VM from the owner's Mac files).
 *   CryptoTokenKit / UseTokens: Enabled=true on macOS 26.7.2.  It makes SecTaskCopyAccessGroups (server_entitlement_helpers.c) add the read-only group com.apple.token to every
 *   client that has no failed app identifier, so an unsigned client's SecItemCopyMatching finds no item (-25300) while add/update/delete have no writable group (-34018).
 *   Evidence: docs/development/SECURITYD.md (secd of macOS 26.7.2 decompiled: SecItemCopyMatching with empty groups is -34018, so the Mac's groups were not empty). */
static inline bool pear_feature_enabled(const char *domain, const char *feature) {
	return !strcmp(domain, "CryptoTokenKit") && !strcmp(feature, "UseTokens");
}
#define os_feature_enabled(domain, feature) pear_feature_enabled(#domain, #feature)
#define os_feature_enabled_simple(domain, feature, def) (def)

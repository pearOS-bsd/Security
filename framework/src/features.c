/* A feature flag that the client code asks for, whose definition is not in the open tree.
 * /System/Library/FeatureFlags/Domain/Security.plist of macOS 26.7.2 has no SystemKeychain flag: off. */
#include <stdbool.h>
bool _SecSystemKeychainAlwaysIsEnabled(void) { return false; }

#pragma once
#include <stdbool.h>
/* feature flags: every flag is off */
#define os_feature_enabled(domain, feature) (false)
#define os_feature_enabled_simple(domain, feature, def) (def)

#pragma once
#include <stdlib.h>
#define os_assert(e) ({ __typeof__(e) _e = (e); if (!_e) abort(); _e; })
#define os_assumes(e) (e)
#define os_assert_zero(e) ({ __typeof__(e) _e = (e); if (_e) abort(); _e; })
#define os_assumes_zero(e) (e)
#define os_crash(...) abort()
#define posix_assert_zero(e) os_assert_zero(e)

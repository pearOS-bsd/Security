/* Apple's blocks `return true;` into a bool block type: before C23 `true` is an int and clang refuses.  BSD-2-Clause. */
#pragma once
#include <stdbool.h>
#undef true
#define true ((bool)1)

#pragma once
#include_next <sandbox.h>
/* libsandbox's filter types, as AtomicFile.cpp and SecTranslocate use them */
typedef enum sandbox_filter_type { SANDBOX_FILTER_NONE = 0, SANDBOX_FILTER_PATH = 1 } sandbox_filter_type;

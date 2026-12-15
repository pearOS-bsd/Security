#pragma once
#include <os/object.h>
typedef struct os_activity_s *os_activity_t;
struct os_activity_scope_state_s { uint64_t opaque[2]; };
#define OS_ACTIVITY_FLAG_DEFAULT 0
#define os_activity_create(d, p, f) ((os_activity_t)0)
#define os_activity_scope(a) ((void)0)
#define os_activity_initiate(d, f, b) (b)()
#define os_activity_apply(a, b) (b)()
#define OS_ACTIVITY_NONE ((os_activity_t)0)
#define OS_ACTIVITY_CURRENT ((os_activity_t)0)

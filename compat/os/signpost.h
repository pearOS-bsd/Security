#pragma once
#include <os/log.h>
typedef uint64_t os_signpost_id_t;
#define OS_SIGNPOST_ID_EXCLUSIVE ((os_signpost_id_t)0xEEEEB0B5B2B2EEEEULL)
#define os_signpost_id_generate(log) ((os_signpost_id_t)1)
#define os_signpost_enabled(log) (false)
#define os_signpost_interval_begin(...) ((void)0)
#define os_signpost_interval_end(...) ((void)0)
#define os_signpost_event_emit(...) ((void)0)

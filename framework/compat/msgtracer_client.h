/* libDiagnosticMessagesClient (closed header).  BSD-2-Clause. */
#pragma once
#include <asl.h>
#ifdef __cplusplus
extern "C" {
#endif
void msgtracer_log_with_keys(const char *domain, int level, ...);
#ifdef __cplusplus
}
#endif

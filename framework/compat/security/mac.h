/* The one call of the MAC framework (the macro in the including file renames it).  BSD-2-Clause. */
#pragma once
#ifdef __cplusplus
extern "C" {
#endif
int __mac_syscall(const char *policy, int call, void *arg);
#ifdef __cplusplus
}
#endif

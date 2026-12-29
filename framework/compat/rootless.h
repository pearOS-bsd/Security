/* libsystem_sandbox (closed header).  BSD-2-Clause. */
#pragma once
#ifdef __cplusplus
extern "C" {
#endif
int rootless_check_trusted(const char *path);
int rootless_check_trusted_fd(int fd);
#ifdef __cplusplus
}
#endif

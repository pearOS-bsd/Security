#pragma once
#include_next <launch.h>
#include <stddef.h>
/* private-era SPI of launchd that the public launch.h of the open tree does not declare */
#ifdef __cplusplus
extern "C"
#endif
int launch_activate_socket(const char *name, int **fds, size_t *cnt);

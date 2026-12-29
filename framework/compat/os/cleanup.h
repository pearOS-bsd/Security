/* <os/cleanup.h> (private, Libc): scope cleanup attributes.  BSD-2-Clause. */
#pragma once
#include <stdlib.h>
#include <unistd.h>
static inline void _pear_os_free(void *p) { free(*(void **)p); }
static inline void _pear_os_close(int *fd) { if (*fd >= 0) close(*fd); }
#define __os_free __attribute__((cleanup(_pear_os_free)))
#define __os_close __attribute__((cleanup(_pear_os_close)))

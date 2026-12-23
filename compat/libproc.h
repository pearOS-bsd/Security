/* SPDX-License-Identifier: BSD-2-Clause
 * libproc.h of the Mac, the one call that secd's watchdog (OSX/sec/ipc/SecdWatchdog.m) uses; libproc is in the shared cache (libsystem_kernel). */
#pragma once
#include <sys/resource.h>
#include <sys/types.h>
int proc_pid_rusage(int pid, int flavor, rusage_info_t *buffer);
#define PROC_PIDPATHINFO_MAXSIZE (4 * 1024)
int proc_pidpath(int pid, void *buffer, uint32_t buffersize);

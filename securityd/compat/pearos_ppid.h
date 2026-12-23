/* SPDX-License-Identifier: BSD-2-Clause
 * securityd's main() daemonises (Daemon::incarnate: fork, the parent exits) unless getppid() == 1, i.e. unless launchd started it.  On macOS launchd is process 1; on
 * pearOS it is the launchd of d, a child of init.  main.cpp is compiled with -Dgetppid=pearos_getppid: 1 when the parent is a launchd, else the real parent.
 * (A forked child is not the process launchd started: the job would be seen as exited and started again on the next look-up.) */
#include <sys/types.h>
#ifdef __cplusplus
extern "C"
#endif
pid_t pearos_getppid(void);

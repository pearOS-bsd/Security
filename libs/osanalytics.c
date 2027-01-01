// SPDX-License-Identifier: BSD-2-Clause
// OSAnalytics.framework: a simulated crash and a stackshot report are written by ReportCrash on the Mac.  pearOS has no such service, so the
// report is not written, and the call says so.
#include <CoreFoundation/CoreFoundation.h>
#include <sys/types.h>
#include <stdbool.h>
#include <stdint.h>
#define EXPORT __attribute__((visibility("default")))
EXPORT bool SimulateCrash(pid_t pid, int64_t code, CFStringRef reason) { (void)pid; (void)code; (void)reason; return false; }
EXPORT bool WriteStackshotReport(CFStringRef reason, int64_t code) { (void)reason; (void)code; return false; }

/* OSAnalytics (private).  BSD-2-Clause. */
#pragma once
#import <Foundation/Foundation.h>
void SimulateCrash(pid_t pid, mach_exception_data_type_t code, NSString *reason);
bool WriteStackshotReport(NSString *reason, mach_exception_data_type_t code);

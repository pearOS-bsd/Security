/* SPDX-License-Identifier: BSD-2-Clause
 * The two power-management calls authd uses (server.m, "is the system in a dark wake"); IOKit.framework of the system provides them. */
#pragma once
#include <stdint.h>
#include <stdbool.h>
typedef uint32_t IOPMSystemPowerStateCapabilities;
IOPMSystemPowerStateCapabilities IOPMConnectionGetSystemCapabilities(void);
bool IOPMIsADarkWake(IOPMSystemPowerStateCapabilities capabilities);

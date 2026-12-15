/* SPDX-License-Identifier: BSD-2-Clause */
#pragma once
#include <os/log.h>
#define os_log_with_args(l, t, fmt, args, ret) pearos_os_log((l), (t), "%s", (fmt))

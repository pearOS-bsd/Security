/* The one classic Mac OS error that systemkeychain.cpp throws (CarbonCore's MacErrors.h).  SPDX-License-Identifier: BSD-2-Clause */
#pragma once
#include <MacTypes.h>
#ifndef paramErr
enum { paramErr = -50 };
#endif

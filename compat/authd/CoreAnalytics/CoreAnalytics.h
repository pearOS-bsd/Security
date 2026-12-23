/* SPDX-License-Identifier: BSD-2-Clause */
#pragma once
#import <Foundation/Foundation.h>
extern void AnalyticsSendEventLazy(NSString *eventName, NSDictionary<NSString *, NSObject *> *(^eventPayloadBuilder)(void));

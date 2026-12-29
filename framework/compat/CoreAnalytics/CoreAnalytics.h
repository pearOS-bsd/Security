/* CoreAnalytics.framework (private): telemetry events.  BSD-2-Clause. */
#pragma once
#import <Foundation/Foundation.h>
#ifdef __cplusplus
extern "C" {
#endif
void AnalyticsSendEvent(NSString *name, NSDictionary *payload);
void AnalyticsSendEventLazy(NSString *name, NSDictionary * (^payload)(void));
#ifdef __cplusplus
}
#endif

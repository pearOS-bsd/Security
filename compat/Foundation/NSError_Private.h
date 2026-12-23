/* NSError's private setter, declared; the class is the system's at run time. */
#pragma once
#import <Foundation/Foundation.h>
@interface NSError (PearPrivate)
+ (void)_setFileNameLocalizationEnabled:(BOOL)enabled;
@end

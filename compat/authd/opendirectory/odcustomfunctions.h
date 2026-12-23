/* SPDX-License-Identifier: BSD-2-Clause
 * The custom function authd calls on the local node (od.m).  In Apple's header these are macros; the strings are in the 26.7.2 binary of authd (docs development/AUTHD.md). */
#pragma once
#import <Foundation/Foundation.h>
#define kODCustomFunctionHasSecureToken @"HasSecureToken"
#define kODHasSecureTokenRecordnameKey @"Recordname"
#define kODHasSecureTokenResultKey @"Result"

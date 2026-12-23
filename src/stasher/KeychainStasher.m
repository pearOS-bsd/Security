/* SPDX-License-Identifier: BSD-2-Clause
 * KeychainStasher: the per-user agent that holds the keychain master key which securityd stashes (securityd/src/keychainstasherinterface.m calls it over NSXPC).
 * Not in Apple's open source: written from the decompiled /usr/libexec/KeychainStasher of macOS 26.7.2 (rea / Ghidra; entry 0x100000d3b, ServiceDelegate
 * listener:shouldAcceptNewConnection: 0x100000bd0, stashKey:withReply: 0x1000016c9, loadKeyWithReply: 0x100001ae3, baseQuery 0x100001587).  The behaviour copied:
 *  - refuses to run as root; Mach service com.apple.security.KeychainStasher; only a client with the entitlement com.apple.private.securityd.stash-agent-client is served;
 *  - the key is a key item of the data protection keychain: class key, label "loginstash", access group com.apple.security.KeychainStasher, accessible
 *    WhenUnlockedThisDeviceOnly, sysbound, not synchronizable (so it is in secd's database of the user, not in a file of the agent);
 *  - stash: nil/empty key -> errSecParam "nil or empty key passed"; SecItemAdd, on errSecDuplicateItem SecItemUpdate of the value; failure -> error(status,
 *    "Stash failed with keychain error");
 *  - load: SecItemCopyMatching returning data; errSecItemNotFound -> "No stashed key found", other status -> "Keychain error"; the key is returned and the item is
 *    deleted afterwards (one-time); a result that is not data -> -67671 "No or bad object: ...";
 *  - errors are NSOSStatusErrorDomain with the status as code and the message as localised description.
 * Left out: the LocalKeychainAnalytics events (no CoreAnalytics here) and the sandbox profile com.apple.security.KeychainStasher (no sandbox here). */
#import <Foundation/Foundation.h>
#import <Foundation/NSXPCConnection.h>
#include <Security/Security.h>
#include <Security/SecItemPriv.h>
#include <unistd.h>
#include <os/log.h>
#import "KeychainStasherProtocol.h"

static NSString *const kStasherService = @"com.apple.security.KeychainStasher";
static NSString *const kStasherEntitlement = @"com.apple.private.securityd.stash-agent-client";

@interface KeychainStasher : NSObject <KeychainStasherProtocol>
@end

@implementation KeychainStasher

- (NSError *)errorWithStatus:(OSStatus)status message:(NSString *)format, ...
{
	if (status == 0) return nil;
	NSString *text = nil;
	if (format) {
		va_list ap; va_start(ap, format);
		text = [[NSString alloc] initWithFormat:format arguments:ap];
		va_end(ap);
	}
	return [NSError errorWithDomain:NSOSStatusErrorDomain code:status userInfo:text ? @{ NSLocalizedDescriptionKey : text } : nil];
}

- (NSMutableDictionary *)baseQuery
{
	return [@{ (id)kSecUseDataProtectionKeychain : @YES,
	           (id)kSecAttrAccessible : (id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
	           (id)kSecAttrSysBound : @1,
	           (id)kSecAttrSynchronizable : @NO,
	           (id)kSecClass : (id)kSecClassKey,
	           (id)kSecAttrApplicationLabel : @"loginstash",
	           (id)kSecAttrAccessGroup : kStasherService } mutableCopy];
}

- (void)stashKey:(NSData *)key withReply:(void (^)(NSError *))reply
{
	os_log(OS_LOG_DEFAULT, "Will attempt to stash key");
	if (!key || key.length == 0) { reply([self errorWithStatus:errSecParam message:@"nil or empty key passed"]); return; }
	NSMutableDictionary *query = [self baseQuery];
	query[(id)kSecValueData] = key;
	OSStatus status = SecItemAdd((__bridge CFDictionaryRef)query, NULL);
	os_log(OS_LOG_DEFAULT, "SecItemAdd result: %ld", (long)status);
	if (status == errSecDuplicateItem) {
		[query removeObjectForKey:(id)kSecValueData];
		status = SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)@{ (id)kSecValueData : key });
		os_log(OS_LOG_DEFAULT, "SecItemUpdate result: %ld", (long)status);
	}
	reply(status == 0 ? nil : [self errorWithStatus:status message:@"Stash failed with keychain error"]);
}

- (void)loadKeyWithReply:(void (^)(NSData *, NSError *))reply
{
	os_log(OS_LOG_DEFAULT, "Will attempt to retrieve stashed key");
	NSMutableDictionary *query = [self baseQuery];
	query[(id)kSecReturnData] = @YES;
	CFTypeRef result = NULL;
	OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
	if (status != 0) {
		reply(nil, [self errorWithStatus:status message:status == errSecItemNotFound ? @"No stashed key found" : @"Keychain error"]);
		return;
	}
	if (result && CFGetTypeID(result) == CFDataGetTypeID()) {
		reply((__bridge_transfer NSData *)result, nil);
		[query removeObjectForKey:(id)kSecReturnData];
		status = SecItemDelete((__bridge CFDictionaryRef)query);
		if (status != 0) os_log_error(OS_LOG_DEFAULT, "Unable to delete masterkey after load: %d", (int)status);
		return;
	}
	reply(nil, [self errorWithStatus:-67671 message:@"No or bad object: %d / %lu / %d", result != NULL, result ? (unsigned long)CFGetTypeID(result) : 0UL, 0]);
	if (result) CFRelease(result);
}

@end

@interface ServiceDelegate : NSObject <NSXPCListenerDelegate>
@end

@implementation ServiceDelegate
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)connection
{
	id entitled = [connection valueForEntitlement:kStasherEntitlement];
	if (entitled && [entitled boolValue]) {
		connection.exportedInterface = [NSXPCInterface interfaceWithProtocol:@protocol(KeychainStasherProtocol)];
		connection.exportedObject = [KeychainStasher new];
		[connection resume];
		return YES;
	}
	os_log_error(OS_LOG_DEFAULT, "KeychainStasher: client not entitled, rejecting connection");
	[connection invalidate];
	return NO;
}
@end

int main(void)
{
	if (geteuid() == 0) {
		os_log_error(OS_LOG_DEFAULT, "KeychainStasher invoked as root, do not want.");
		return 1;
	}
	@autoreleasepool {
		os_log(OS_LOG_DEFAULT, "Invoked with uid %d", geteuid());
		ServiceDelegate *delegate = [ServiceDelegate new];
		NSXPCListener *listener = [[NSXPCListener alloc] initWithMachServiceName:kStasherService];
		listener.delegate = delegate;
		[listener resume];
		[[NSRunLoop currentRunLoop] run];
	}
	return 0;
}

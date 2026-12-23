/* SPDX-License-Identifier: BSD-2-Clause
 * Our own minimal declarations of the NSXPC classes (public API and the private calls Apple's Security sources make): the open Foundation headers have none.
 * The classes are the system's at run time.  This is the only copy: every build script searches compat/ before its other header folders. */
#pragma once
#import <Foundation/Foundation.h>
#include <bsm/libbsm.h>
@class NSXPCConnection, NSXPCListener, NSXPCInterface, NSXPCListenerEndpoint;
@protocol NSXPCListenerDelegate <NSObject>
@optional
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection;
@end
@interface NSXPCInterface : NSObject
+ (NSXPCInterface *)interfaceWithProtocol:(Protocol *)protocol;
- (void)setClasses:(NSSet<Class> *)classes forSelector:(SEL)sel argumentIndex:(NSUInteger)arg ofReply:(BOOL)ofReply;
@end
@interface NSXPCListenerEndpoint : NSObject <NSSecureCoding>
@end
@interface NSXPCConnection : NSObject
@property (retain) NSXPCInterface *exportedInterface;
@property (retain) id exportedObject;
@property (retain) NSXPCInterface *remoteObjectInterface;
@property (copy) void (^interruptionHandler)(void);
@property (copy) void (^invalidationHandler)(void);
@property (readonly) audit_token_t auditToken;
@property (readonly) pid_t processIdentifier;
@property (readonly) uid_t effectiveUserIdentifier;
- (instancetype)initWithMachServiceName:(NSString *)name options:(NSUInteger)options;
- (instancetype)initWithListenerEndpoint:(NSXPCListenerEndpoint *)endpoint;
- (id)valueForEntitlement:(NSString *)entitlement;
- (void)_setTargetUserIdentifier:(uid_t)uid;	/* private: the connection goes to the user's instance of the service (securityd, root, to the agent of a user) */
- (id)remoteObjectProxy;
- (id)remoteObjectProxyWithErrorHandler:(void (^)(NSError *error))handler;
- (id)synchronousRemoteObjectProxyWithErrorHandler:(void (^)(NSError *error))handler;
- (void)activate;
- (void)resume;
- (void)invalidate;
@end
@interface NSXPCListener : NSObject
@property (assign) id<NSXPCListenerDelegate> delegate;
@property (readonly, retain) NSXPCListenerEndpoint *endpoint;
- (instancetype)initWithMachServiceName:(NSString *)name;
+ (NSXPCListener *)anonymousListener;
- (void)activate;
- (void)resume;
@end

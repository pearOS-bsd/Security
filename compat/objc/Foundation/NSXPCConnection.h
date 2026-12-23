/* SPDX-License-Identifier: BSD-2-Clause
 * Our own minimal declarations of the NSXPC classes that the headers of secd mention (the classes are in the Mac's Foundation). */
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
- (id)valueForEntitlement:(NSString *)entitlement;
- (void)_setTargetUserIdentifier:(uid_t)uid;	/* private: the connection goes to the user's instance of the service (securityd, root, to the agent of a user) */
- (void)activate;
@property (readonly) uid_t effectiveUserIdentifier;
- (instancetype)initWithMachServiceName:(NSString *)name options:(NSUInteger)options;
- (instancetype)initWithListenerEndpoint:(NSXPCListenerEndpoint *)endpoint;
- (id)remoteObjectProxy;
- (id)remoteObjectProxyWithErrorHandler:(void (^)(NSError *error))handler;
- (id)synchronousRemoteObjectProxyWithErrorHandler:(void (^)(NSError *error))handler;
- (void)resume;
- (void)invalidate;
@end
@interface NSXPCListener : NSObject
@property (assign) id<NSXPCListenerDelegate> delegate;
@property (readonly, retain) NSXPCListenerEndpoint *endpoint;
- (instancetype)initWithMachServiceName:(NSString *)name;
+ (NSXPCListener *)anonymousListener;
- (void)resume;
- (void)activate;
@end

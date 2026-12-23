/* The public NSXPCConnection API (Foundation, macOS 10.8 and later) as declarations: the open Foundation headers have none.  The classes are the system's at run time. */
#pragma once
#import <Foundation/Foundation.h>
#include <bsm/libbsm.h>
@class NSXPCConnection, NSXPCListener, NSXPCInterface;
@protocol NSXPCListenerDelegate <NSObject>
@optional
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection;
@end
@interface NSXPCInterface : NSObject
+ (NSXPCInterface *)interfaceWithProtocol:(Protocol *)protocol;
@end
@interface NSXPCConnection : NSObject
- (instancetype)initWithMachServiceName:(NSString *)name options:(NSUInteger)options;
@property (retain) NSXPCInterface *remoteObjectInterface;
@property (retain) NSXPCInterface *exportedInterface;
@property (retain) id exportedObject;
@property (readonly) pid_t processIdentifier;
@property (readonly) audit_token_t auditToken;
- (id)valueForEntitlement:(NSString *)entitlement;
- (id)synchronousRemoteObjectProxyWithErrorHandler:(void (^)(NSError *error))handler;
- (void)resume;
- (void)invalidate;
@end
@interface NSXPCListener : NSObject
- (instancetype)initWithMachServiceName:(NSString *)name;
@property (assign) id<NSXPCListenerDelegate> delegate;
- (void)resume;
@end

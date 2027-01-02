/* SPDX-License-Identifier: BSD-2-Clause
 * The objects of CFOpenDirectory.  They are Objective-C objects of these classes, so that an ODNodeRef is an ODNode as on a Mac;
 * CFRetain / CFRelease / CFGetTypeID reach them through -retain, -release and -_cfTypeID.  No Apple or Foundation header: what is
 * needed of NSObject (libobjc) is declared here.  Included by CFOpenDirectory.m only. */
typedef unsigned long NSUInteger;
typedef signed char BOOL;
#define YES ((BOOL)1)
#define NO ((BOOL)0)
#define nil ((id)0)

__attribute__((visibility("default"), objc_root_class))
@interface NSObject
{
	Class isa;
}
+ (id)alloc;
+ (id)new;
- (id)init;
- (void)dealloc;
- (id)retain;
- (oneway void)release;
- (id)autorelease;
- (BOOL)isKindOfClass:(Class)c;
+ (Class)class;
@end

typedef const struct __CFRunLoop *CFRunLoopRef;
@class ODQuery, ODRecord, ODNode;

__attribute__((visibility("default")))
@interface ODSession : NSObject
{
@public
	CFDictionaryRef options;
}
@end

__attribute__((visibility("default")))
@interface ODNode : NSObject
{
@public
	unsigned char uuid[16];
	CFStringRef name;
	ODSession *session;
	int shared;	/* the daemon's node is the one of every node of this name without credentials */
}
@end

/* node: the node the record lives in (AppleMetaNodeLocation: a record found through /Search is asked for in /Local/Default).
 * wanted: the attributes that were asked for by name; a read of another one asks the daemon again, as the framework does. */
__attribute__((visibility("default")))
@interface ODRecord : NSObject
{
@public
	ODNode *node;
	CFStringRef type, name;
	CFMutableDictionaryRef attrs;
	CFMutableArrayRef wanted;
}
@end

/* A query runs on its own serial queue as soon as results are asked for; ODQueryCopyResults waits for them, a delegate or a callback
 * gets them on its run loop, dispatch queue or operation queue. */
__attribute__((visibility("default")))
@interface ODQuery : NSObject
{
@public
	ODNode *node;
	CFDictionaryRef args;
	dispatch_queue_t serial;
	dispatch_semaphore_t ready;	/* signalled once when the daemon has answered */
	CFMutableArrayRef results;	/* not yet handed out */
	CFErrorRef failure;
	CFDataRef query_id;
	int started, done;
	/* where the results go */
	void (*callback)(ODQuery *, CFArrayRef, CFErrorRef, void *);
	void *info;
	id delegate;			/* not retained, as a delegate */
	CFRunLoopRef loop;
	CFStringRef mode;
	dispatch_queue_t target;
	id operations;			/* NSOperationQueue */
}
@end

__attribute__((visibility("default")))
@interface ODContext : NSObject
{
@public
	CFDataRef data;
}
@end

typedef ODSession *ODSessionRef;
typedef ODNode *ODNodeRef;
typedef ODRecord *ODRecordRef;
typedef ODQuery *ODQueryRef;
typedef ODContext *ODContextRef;

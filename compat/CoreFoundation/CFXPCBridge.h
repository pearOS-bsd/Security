#pragma once
#include <CoreFoundation/CoreFoundation.h>
#include <xpc/xpc.h>
CFTypeRef _CFXPCCreateCFObjectFromXPCObject(xpc_object_t object);
xpc_object_t _CFXPCCreateXPCObjectFromCFObject(CFTypeRef object);
xpc_object_t _CFXPCCreateXPCMessageWithCFObject(CFTypeRef object);
CFTypeRef _CFXPCCreateCFObjectFromXPCMessage(xpc_object_t message);

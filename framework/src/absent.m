/* The protobuf classes of SFAnalytics' collection rules need ProtocolBuffer.framework's private reader and writer; a rule set cannot be read, so
 * init answers nil.  BSD-2-Clause. */
#import <Foundation/Foundation.h>
@interface SECSFARules : NSObject
@end
@implementation SECSFARules
- (instancetype)initWithData:(NSData *)data { (void)data; return nil; }
@end
@interface SECSFAVersion : NSObject
@end
@implementation SECSFAVersion
- (instancetype)initWithData:(NSData *)data { (void)data; return nil; }
@end
@interface SECSFAAction : NSObject
@end
@implementation SECSFAAction
@end
@interface SECSFAActionAutomaticBugCapture : NSObject
@end
@implementation SECSFAActionAutomaticBugCapture
@end
@interface SECSFAActionDropEvent : NSObject
@end
@implementation SECSFAActionDropEvent
@end
@interface SECSFAActionTapToRadar : NSObject
@end
@implementation SECSFAActionTapToRadar
@end
@interface SECSFAEventFilter : NSObject
@end
@implementation SECSFAEventFilter
@end
@interface SECSFAEventRule : NSObject
@end
@implementation SECSFAEventRule
@end
@interface SECSFAVersionMatch : NSObject
@end
@implementation SECSFAVersionMatch
@end

/* iCloud Keychain password sharing: no source is published.  The classes exist so that the libraries which bind them load; they answer no message. */
#define ABSENT_CLASS(name) @interface name : NSObject @end @implementation name @end
ABSENT_CLASS(KCSharingGroup)
ABSENT_CLASS(KCSharingGroupCreateRequest)
ABSENT_CLASS(KCSharingGroupDeleteRequest)
ABSENT_CLASS(KCSharingGroupFetchRequest)
ABSENT_CLASS(KCSharingGroupLeaveRequest)
ABSENT_CLASS(KCSharingGroupManager)
ABSENT_CLASS(KCSharingGroupUpdateInfo)
ABSENT_CLASS(KCSharingGroupUpdateRequest)
ABSENT_CLASS(KCSharingParticipant)

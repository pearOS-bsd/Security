/* libaks' ACL keys, as the CFString constants of the Mac's Security.framework hold them (read with lldb, docs development/SECURITY-FRAMEWORK.md). */
#pragma once
#define kAKSKeyAcl CFSTR("acl")
#define kAKSKeyAclParamRequirePasscode CFSTR("prp")
#define kAKSKeyOpAttest CFSTR("oa")
#define kAKSKeyOpComputeKey CFSTR("ock")
#define kAKSKeyOpDecrypt CFSTR("od")
#define kAKSKeyOpDefaultAcl CFSTR("dacl")
#define kAKSKeyOpDelete CFSTR("odel")
#define kAKSKeyOpEncrypt CFSTR("oe")
#define kAKSKeyOpKEMDecapsulate CFSTR("okd")
#define kAKSKeyOpSign CFSTR("osgn")

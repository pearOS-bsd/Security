/* The names of the access control constraints that SecAccessControl.m takes from ACMLib (closed).  The strings are the ones the Mac's
 * Security.framework refers to in the same functions (macOS 26.7.2 disassembled, docs development/SECURITY-FRAMEWORK.md). */
#pragma once
#define kACMPolicyDeviceOwnerAuthentication	"DeviceOwnerAuthentication"
#define kACMKeyAclConstraintPolicy		"cpo"
#define kACMKeyAclConstraintUserPasscode	"cup"
#define kACMKeyAclConstraintBio			"cbio"
#define kACMKeyAclConstraintKofN		"ckon"
#define kACMKeyAclConstraintWatch		"cwtch"
#define kACMKeyAclParamBioCatacombUUID		"pbioc"
#define kACMKeyAclParamBioDatabaseHash		"pbioh"
#define kACMKeyAclParamKofN			"pkofn"

#!/bin/sh
# Apple's secd (the keychain daemon, upstream/apple-Security keychain/securityd + OSX/sec/ipc/server.c) as a Mach-O program on FreeBSD, like build.sh does for trustd.
#   sh build.sh OUT && sh build-secd.sh OUT     (build.sh makes the header tree and the objects of the shared utilities; this one adds secd's own)
set -e
H="$(cd "$(dirname "$0")" && pwd)"; O="${1:-$H/out}"; W="${SDK_WORK:-/root/oss}"; I="$W/sdk/usr/include"; S="$H/upstream/apple-Security"
RES=$(ls -d /usr/local/llvm*/lib/clang/*/include 2>/dev/null | tail -1); LD=$(ls /usr/local/llvm*/bin/ld64.lld 2>/dev/null | tail -1); CC="${CC:-clang}"
[ -d "$O/hdr" ] && [ -d "$O/fw" ] || { echo "run build.sh $O first"; exit 1; }
# AKS_KERNEL=1: the key store is the AppleKeyStore service of the kernel (darwinator feat/applekeystore) reached through Apple's libaks of the shared cache: src/secd/aks.c is not linked
# SYSTEM=1: securityd_system, the same sources with SECURITYD_SYSTEM=1 (Mach service com.apple.securityd.systemkeychain, /Library/Keychains/system-keychain-2.db)
if [ -n "$SYSTEM" ]; then EXTRA_DEFS="$EXTRA_DEFS -DSECURITYD_SYSTEM=1"; NAME=securityd_system; SODIR=so-system; else NAME=secd; SODIR=so; fi
LIBTRUSTD_DEF=""; . "$H/flags.sh"
K="$S/keychain/securityd"; SO="$O/$SODIR"; rm -rf "$SO"; mkdir -p "$SO"
# schema 13.0 of the Mac's secd (Security-61901.160.44): the open tag 120.67 has 12.12.  The delta is a patch of our own over the unmodified upstream file (src/secd/SecItemSchema-v13.patch)
# V12=1: without the patch (schema 12.12, the open tag), only to test the upgrade 12.12 -> 13.0
cp "$K/SecItemSchema.c" "$O/SecItemSchema.c" && { [ -n "$V12" ] || patch -s "$O/SecItemSchema.c" < "$H/src/secd/SecItemSchema-v13.patch"; } || { echo "schema patch failed"; exit 1; }
fail=0
cc_c() { o="$SO/$(echo "${1#$H/}" | tr '/' '_').o"; $CC $CF -c "$1" -o "$o" 2>"$o.log" || { echo "FAILED ${1#$H/}: $(grep -m2 error: "$o.log")"; fail=1; return 0; }; rm -f "$o.log"; }
# Objective-C: the open Foundation headers of dyld/tools/sdk (made by build.sh in $O/ravyn), our declarations of the classes Apple keeps private (compat/objc)
OCF="$T $DEFS -x objective-c -fobjc-runtime=macosx-14.0 -fobjc-arc -fblocks -O1 -g0 -Wno-everything -Werror=implicit-function-declaration -include $H/compat/prelude.h -include $H/compat/security_undeclared.h -include $H/compat/objc/pear_foundation_compat.h -I$K/SecDbKeychainV7-protobufs/generated_source -isystem $H/compat/objc -isystem $O/ravyn $INC"
cc_m() { o="$SO/$(echo "${1#$H/}" | tr '/' '_').o"; $CC $OCF -c "$1" -o "$o" 2>"$o.log" || { echo "FAILED ${1#$H/}: $(grep -m3 error: "$o.log")"; fail=1; return 0; }; rm -f "$o.log"; }
for f in $S/OSX/sec/ipc/server.c $K/SecDbItem.c $K/SecDbQuery.c $K/SecItemBackupServer.c $K/SecItemDataSource.c $K/SecItemDb.c $O/SecItemSchema.c $K/SecItemServer.c $K/SecKeybagSupport.c $K/spi.c \
	$S/OSX/utilities/SecAKSWrappers.c $(ls $H/src/secd/*.c | { [ -n "$AKS_KERNEL" ] && grep -v "/aks\.c$" || cat; }); do [ -f "$f" ] && cc_c "$f"; done
for f in $K/SecDbKeychainItem.m $K/SecDbKeychainItemV7.m $K/SecDbKeychainMetadataKeyStore.m $K/SecAKSObjCWrappers.m $K/KCSharingStubXPCListenerDelegate.m $S/OSX/sec/ipc/server_endpoint.m $K/SecDbKeychainV7-protobufs/generated_source/*.m \
	$H/src/secd/server_security_helpers.m $S/OSX/sec/ipc/util.m $S/OSX/sec/ipc/SecdWatchdog.m; do [ -f "$f" ] && cc_m "$f"; done
[ $fail = 0 ] || exit 1
# the objects of the shared utilities (build.sh): everything but trustd's own files
SHARED=$(ls "$O"/o/*.o | grep -v -e "trust_trustd_" -e "src_trustd_\(anchors\|caissuer\|http\|ocspfetch\|stubs\)" -e "/validupdate\.o" -e policygraph)
"$LD" -arch x86_64 -platform_version macos 14.0 14.0 -undefined "${UNDEF:-dynamic_lookup}" -dead_strip -e _main -o "$O/$NAME" "$SO"/*.o $SHARED \
	-L"$H/darwin-tbd" -lSystem "$O/fw/CoreFoundation.tbd" "$O/fw/Security.tbd" "$O/fw/libsqlite3.tbd" "$O/fw/libz.tbd" "$O/fw/libobjc.tbd" "$O/fw/Foundation.tbd"
echo "built $O/$NAME"

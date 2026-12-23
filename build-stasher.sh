#!/bin/sh
# The keychain stasher: the agent /usr/libexec/KeychainStasher (src/stasher, written from the decompiled agent of macOS 26.7.2) and Apple's own client side in securityd,
# securityd/src/keychainstasherinterface.m (compiled as stasher-iface.o: securityd/build.sh links it in place of the weak stand-ins of src/securityd/support.c).
#   sh build.sh OUT && sh build-stasher.sh OUT     (after build.sh: header tree, the open Foundation headers in OUT/ravyn)
set -e
H="$(cd "$(dirname "$0")" && pwd)"; O="${1:-$H/out}"; W="${SDK_WORK:-/root/oss}"; I="$W/sdk/usr/include"; S="$H/upstream/apple-Security"
RES=$(ls -d /usr/local/llvm*/lib/clang/*/include 2>/dev/null | tail -1); LD=$(ls /usr/local/llvm*/bin/ld64.lld 2>/dev/null | tail -1); CC="${CC:-clang}"
RAVYN="${RAVYN:-$O/ravyn}"
[ -d "$O/hdr" ] && [ -d "$O/fw" ] && [ -d "$RAVYN" ] || { echo "run build.sh $O first (RAVYN=$RAVYN)"; exit 1; }
LIBTRUSTD_DEF=""; . "$H/flags.sh"
OCF="$T $DEFS -x objective-c -fobjc-runtime=macosx-14.0 -fobjc-arc -fblocks -O1 -g0 -Wno-everything -Werror=implicit-function-declaration -include $H/compat/prelude.h -include $H/compat/security_undeclared.h -include $H/compat/objc/pear_foundation_compat.h -include Security/SecBase.h -I$H/src/stasher -isystem $H/compat/objc -isystem $RAVYN $INC"
mkdir -p "$O/st"
$CC $OCF -c "$H/src/stasher/KeychainStasher.m" -o "$O/st/KeychainStasher.o"
$CC $OCF -c "$S/securityd/src/keychainstasherinterface.m" -o "$O/stasher-iface.o"
"$LD" -arch x86_64 -platform_version macos 14.0 14.0 -undefined "${UNDEF:-dynamic_lookup}" -dead_strip -e _main -o "$O/KeychainStasher" "$O/st/KeychainStasher.o" \
	-L"$H/darwin-tbd" -lSystem "$O/fw/CoreFoundation.tbd" "$O/fw/Security.tbd" "$O/fw/libobjc.tbd" "$O/fw/Foundation.tbd"
echo "built $O/KeychainStasher and $O/stasher-iface.o"

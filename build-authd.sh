#!/bin/sh
# Apple's authd (upstream/apple-Security/OSX/authd, Security-61901.120.67; the XPC service authd.xpc of Security.framework, label com.apple.authd) as a Mach-O program on FreeBSD,
# like build-secd.sh does for secd.
#   sh build.sh OUT && sh build-authd.sh OUT      (build.sh makes the header tree)     SURVEY=1: compile only, list what stops
set -e
H="$(cd "$(dirname "$0")" && pwd)"; O="${1:-$H/out}"; W="${SDK_WORK:-/root/oss}"; I="$W/sdk/usr/include"; S="$H/upstream/apple-Security"
RES=$(ls -d /usr/local/llvm*/lib/clang/*/include 2>/dev/null | tail -1); LD=$(ls /usr/local/llvm*/bin/ld64.lld 2>/dev/null | tail -1); CC="${CC:-clang}"
[ -d "$O/hdr" ] && [ -d "$O/fw" ] || { echo "run build.sh $O first"; exit 1; }
LIBTRUSTD_DEF="-DSEC_IOS_ON_OSX=0"; . "$H/flags.sh"
[ -f "$W/launchd/liblaunch/bootstrap.h" ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/launchd "$W/launchd"	# the open source of launchd: its bootstrap.h (as securityd/fetch-sources.sh)
A="$S/OSX/authd"; AO="$O/authd-o"; AH="$O/authd-hdr"; rm -rf "$AO" "$AH"; mkdir -p "$AO" "$AH/servers" "$AH/IOKit"
# headers of the open sources that are not ours to keep (launchd's bootstrap, xnu's IOMessage.h)
cp "$W/launchd/liblaunch/bootstrap.h" "$AH/servers/"; cp "$W/launchd/liblaunch/bootstrap_priv.h" "$AH/"
AINC="-iquote $A -I$A -I$S/OSX/libsecurity_authorization/lib -I$S/OSX/libsecurity_utilities/lib -I$S/OSX/libsecurity_codesigning/lib -I$S/OSX/libsecurity_checkpw/lib -I$S/OSX/libsecurity_keychain/lib -I$S/OSX/libsecurity_cssm/lib -I$S/OSX/libsecurity_cdsa_utilities/lib -I$S/OSX/libsecurity_cdsa_utils/lib -I$S/OSX/libsecurity_ocspd/lib -I$S/OSX/libsecurityd/lib -I$H/compat/authd -I$AH -include $H/compat/authd/authd_compat.h -idirafter $H/upstream/openbsm"
fail=0
cc_c() { o="$AO/$(basename "$1").o"; $CC $CF $AINC -include $A/security.auth-Prefix.pch -c "$1" -o "$o" 2>"$o.log" || { echo "FAILED ${1#$H/}: $(grep -m3 error: "$o.log")"; fail=1; return 0; }; rm -f "$o.log"; }
OCF="$T $DEFS -x objective-c -fobjc-runtime=macosx-14.0 -fobjc-arc -fblocks -O1 -g0 -Wno-everything -Werror=implicit-function-declaration -include $H/compat/prelude.h -include $H/compat/security_undeclared.h -include $H/compat/objc/pear_foundation_compat.h -include $H/compat/authd/authd_foundation.h -isystem $O/ravyn $INC $AINC -include $A/security.auth-Prefix.pch"
cc_m() { o="$AO/$(basename "$1").o"; $CC $OCF -c "$1" -o "$o" 2>"$o.log" || { echo "FAILED ${1#$H/}: $(grep -m3 error: "$o.log")"; fail=1; return 0; }; rm -f "$o.log"; }
for f in $A/*.c $H/src/trustd/log.c; do cc_c "$f"; done
for f in $(ls $A/*.m | grep -v -e PreloginUserDb.m); do cc_m "$f"; done; cc_m "$H/src/authd/prelogin.m"
[ -z "$SURVEY" ] || { echo "survey done (fail=$fail)"; exit 0; }
[ $fail = 0 ] || exit 1
stub() { printf -- "--- !tapi-tbd\ntbd-version:     4\ntargets:         [ x86_64-macos ]\ninstall-name:    '%s'\ncurrent-version: 1\nexports:\n  - targets:         [ x86_64-macos ]\n    symbols:         []\n...\n" "$2" > "$O/fw/$1.tbd"; }
stub OpenDirectory /System/Library/Frameworks/OpenDirectory.framework/Versions/A/OpenDirectory
stub IOKit /System/Library/Frameworks/IOKit.framework/Versions/A/IOKit
stub CoreAnalytics /System/Library/PrivateFrameworks/CoreAnalytics.framework/Versions/A/CoreAnalytics
stub libbsm /usr/lib/libbsm.0.dylib
"$LD" -arch x86_64 -platform_version macos 14.0 14.0 -undefined "${UNDEF:-dynamic_lookup}" -dead_strip -e _main -o "$O/authd" "$AO"/*.o \
	-L"$H/darwin-tbd" -lSystem "$O/fw/CoreFoundation.tbd" "$O/fw/Foundation.tbd" "$O/fw/Security.tbd" "$O/fw/libsqlite3.tbd" "$O/fw/libobjc.tbd" "$O/fw/OpenDirectory.tbd" "$O/fw/IOKit.tbd" "$O/fw/CoreAnalytics.tbd" "$O/fw/libbsm.tbd"
echo "built $O/authd"
# authorizationhost (ours, src/authorizationhost): the host of the privileged mechanism builtin:authenticate that authd asks when the password of a request is not good enough
$CC --target=x86_64-apple-macosx14.0 -fblocks -O1 -ffreestanding -fno-builtin -fno-stack-protector -Wall -c "$H/src/authorizationhost/authorizationhost.c" -o "$O/authorizationhost.o"
"$LD" -arch x86_64 -platform_version macos 14.0 14.0 -undefined dynamic_lookup -e _main -o "$O/authorizationhost" "$O/authorizationhost.o" -L"$H/darwin-tbd" -lSystem "$O/fw/Security.tbd"
echo "built $O/authorizationhost"

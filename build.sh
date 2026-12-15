#!/bin/sh
# Apple's trustd (upstream/apple-Security) as a Mach-O daemon for pearOS, built on FreeBSD without a Mac: clang for x86_64-apple-macosx + ld64.lld and the
# header tree of dyld/tools/sdk (open sources).  Symbols bind at run time to the frameworks the dyld finds.
#   sh build.sh [OUTDIR]        SDK_WORK (default /root/oss) = where dyld/tools/sdk was run
set -e
H="$(cd "$(dirname "$0")" && pwd)"; O="${1:-$H/out}"; W="${SDK_WORK:-/root/oss}"; I="$W/sdk/usr/include"
S="$H/upstream/apple-Security"
RES=$(ls -d /usr/local/llvm*/lib/clang/*/include 2>/dev/null | tail -1); LD=$(ls /usr/local/llvm*/bin/ld64.lld 2>/dev/null | tail -1); CC="${CC:-clang}"
rm -rf "$O/o" "$O/ravyn"; mkdir -p "$O/o" "$O/hdr/kern" "$O/hdr/Security" "$O/hdr/bsm" "$O/hdr/libDER" "$O/fw"
# headers that are not ours to keep: taken from the host and the open trees at build time
cp /usr/local/include/sqlite3.h /usr/local/include/sqlite3ext.h /usr/include/zlib.h /usr/include/zconf.h "$W"/Libinfo/membership.subproj/*.h "$O/hdr/"
cp "$W"/xnu/bsd/bsm/*.h "$I"/bsm/*.h "$H/compat/libbsm.h" "$O/hdr/bsm/"
cp "$W"/xnu/osfmk/kern/cs_blobs.h "$O/hdr/kern/"	# sys/codesign.h includes it
cp "$S/trust/headers/SecAppleCorporateAnchors.h" "$S/keychain/headers/SecItemFetchOutOfBandPriv.h" "$O/hdr/Security/"
cp "$H"/upstream/apple-libDER/libDER/*.h "$O/hdr/libDER/"
[ -f "$O/hdr/libDER/DERItem.h" ] || printf "#pragma once\n#include <libDER/libDER.h>\n" > "$O/hdr/libDER/DERItem.h"	# the header tree has a newer DERItem.h: one definition
T="--target=x86_64-apple-macosx14.0 -D__DARWIN_ONLY_UNIX_CONFORMANCE=1 -DXNU_PLATFORM_MacOSX -nostdinc -isystem $RES -isystem $I"
DEFS="-DSEC_IOS_ON_OSX=1 -DLIBTRUSTD=1 $EXTRA_DEFS"
INC="-I$H/compat -I$O/hdr -I$S/header_symlinks/iOS -I$S/header_symlinks/macOS -I$S/header_symlinks -I$S -I$S/OSX -I$S/OSX/utilities -I$S/OSX/sec -I$S/keychain/headers -I$S/trust -I$S/trust/headers -I$S/OSX/sec/Security -I$S/OSX/sec/ipc -I$S/base -I$S/OSX/libsecurity_asn1 -I$S/keychain/securityd -I$S/OSX/sec/SharedWebCredential -isystem $W/sdk/stubs"
CF="$T $DEFS -include $H/compat/prelude.h -include $H/compat/security_undeclared.h -std=gnu11 -fblocks -O1 -g0 -Wno-everything -Werror=implicit-function-declaration -Werror=int-conversion $INC"
cc_one() {	# source -> object
	o="$O/o/$(echo "${1#$H/}" | tr '/' '_').o"
	$CC $CF -c "$1" -o "$o" 2>"$o.log" || { echo "FAILED ${1#$H/}: $(grep -m2 error: "$o.log")"; return 1; }
	rm -f "$o.log"
}
fail=0
for f in ${SOURCES:-$(ls $S/trust/trustd/*.c) $H/upstream/apple-libDER/libDER/*.c $(ls $S/OSX/utilities/*.c | grep -v SecAKSWrappers) $S/OSX/sec/Security/SecuritydXPC.c $S/OSX/sec/ipc/server_entitlement_helpers.c $H/src/trustd/*.c}; do [ -f "$f" ] || continue; cc_one "$f" || fail=1; done
[ -z "$SURVEY" ] || { echo "survey done (fail=$fail)"; exit 0; }	# SURVEY=1 SOURCES="files": only compile, to see what stops
# the certificate policy graph (RFC 5280 policy validation) is Objective-C: the open Foundation headers of dyld/tools/sdk, patched as apps/controlcenter-cocoa does
cp -R "$W/sdk/ravyn" "$O/ravyn"
grep -rl "typedef float CGFloat;" "$O/ravyn" | while read f; do sed -i.bak "s/typedef float CGFloat;/typedef double CGFloat;/" "$f"; rm -f "$f.bak"; done
sed -i.bak "s/typedef enum NSComparisonResult {/typedef enum NSComparisonResult : long {/" "$O/ravyn/Foundation/NSObject.h"; rm -f "$O/ravyn/Foundation/NSObject.h.bak"
$CC $T $DEFS -x objective-c -fobjc-runtime=macosx-14.0 -fobjc-arc -fblocks -O1 -Wno-everything -Werror=implicit-function-declaration -include "$H/compat/prelude.h" -include "$H/compat/security_undeclared.h" \
	-include "$H/compat/policygraph_compat.h" -isystem "$O/ravyn" $INC -c "$S/trust/trustd/policygraph.m" -o "$O/o/policygraph.o" || fail=1
[ $fail = 0 ] || exit 1
# link: one text stub (install name only) for each library; every symbol is looked up at run time (flat namespace).
stub() {	# name install-name
	printf -- "--- !tapi-tbd\ntbd-version:     4\ntargets:         [ x86_64-macos ]\ninstall-name:    '%s'\ncurrent-version: 1\nexports:\n  - targets:         [ x86_64-macos ]\n    symbols:         []\n...\n" "$2" > "$O/fw/$1.tbd"
}
stub CoreFoundation /System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation
stub Security /System/Library/Frameworks/Security.framework/Versions/A/Security
stub libsqlite3 /usr/lib/libsqlite3.dylib
stub libz /usr/lib/libz.1.dylib
stub libobjc /usr/lib/libobjc.A.dylib
stub Foundation /System/Library/Frameworks/Foundation.framework/Versions/C/Foundation
"$LD" -arch x86_64 -platform_version macos 14.0 14.0 -undefined dynamic_lookup -dead_strip -e _main -o "$O/trustd" "$O"/o/*.o \
	-L"$H/../d/darwin/tccd" -L"$H/darwin-tbd" -lSystem "$O/fw/CoreFoundation.tbd" "$O/fw/Security.tbd" "$O/fw/libsqlite3.tbd" "$O/fw/libz.tbd" "$O/fw/libobjc.tbd" "$O/fw/Foundation.tbd"
echo "built $O/trustd"
# the system anchors: Apple's open-source security_certificates, one DER file per root, named by its SHA-256 (the naming of Certificates.bundle)
A="$O/Certificates.bundle/Contents/Resources/Anchors"; rm -rf "$O/Certificates.bundle"; mkdir -p "$A"
for f in "$H"/upstream/security_certificates/roots/*; do
	if head -c 27 "$f" | grep -q -- "-----BEGIN"; then openssl x509 -in "$f" -outform der -out "$O/o/a.der"; else cp "$f" "$O/o/a.der"; fi
	cp "$O/o/a.der" "$A/$( (sha256 -q "$O/o/a.der" 2>/dev/null || sha256sum "$O/o/a.der" | cut -d' ' -f1) | tr a-f A-F).cer"
done
echo "anchors: $(ls "$A" | wc -l | tr -d ' ')"

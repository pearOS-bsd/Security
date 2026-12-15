#!/bin/sh
# secd (securityd) compile survey on the FreeBSD build VM: which of Apple's secd sources compile with the open header tree, which stop and at what.
#   sh tests/secd-survey.sh [OUTDIR]       (needs the VM setup of build.sh: SDK_WORK, clang for x86_64-apple-macosx, ld64.lld)
# C files: the real compile (build.sh with SURVEY=1).  Objective-C files: -fsyntax-only against the open Foundation headers (dyld/tools/sdk/ravyn).
# USE_KEYSTORE=0 here only so the survey does not need libaks's ACL parts (ACMLib); the key store itself (src/secd/aks.c) is still to be written.
H="$(cd "$(dirname "$0")/.." && pwd)"; O="${1:-$H/out-secd}"; S="$H/upstream/apple-Security"; W="${SDK_WORK:-/root/oss}"
echo "== C"
SURVEY=1 EXTRA_DEFS="-DUSE_KEYSTORE=0 -DTARGET_OS_OSX=1" SOURCES="$S/OSX/sec/ipc/server.c $(ls $S/keychain/securityd/*.c) $S/OSX/utilities/SecAKSWrappers.c" sh "$H/build.sh" "$O" 2>&1 | cut -c1-300
echo "== Objective-C (first errors per file)"
RES=$(ls -d /usr/local/llvm*/lib/clang/*/include | tail -1); I="$W/sdk/usr/include"
T="--target=x86_64-apple-macosx14.0 -D__DARWIN_ONLY_UNIX_CONFORMANCE=1 -DXNU_PLATFORM_MacOSX -nostdinc -isystem $RES -isystem $I"
INC="-I$H/compat -I$O/hdr -I$S/header_symlinks/iOS -I$S/header_symlinks/macOS -I$S/header_symlinks -I$S -I$S/OSX -I$S/OSX/utilities -I$S/OSX/sec -I$S/keychain/headers -I$S/trust -I$S/trust/headers -I$S/OSX/sec/Security -I$S/OSX/sec/ipc -I$S/base -I$S/OSX/libsecurity_asn1 -I$S/keychain/securityd -I$S/OSX/sec/SharedWebCredential -isystem $W/sdk/stubs"
for f in $S/keychain/securityd/*.m $S/OSX/sec/ipc/*.m; do
	r=$(clang $T -DSEC_IOS_ON_OSX=1 -DLIBTRUSTD=1 -DUSE_KEYSTORE=0 -DTARGET_OS_OSX=1 -x objective-c -fobjc-runtime=macosx-14.0 -fobjc-arc -fblocks -O0 -Wno-everything -include "$H/compat/prelude.h" -include "$H/compat/security_undeclared.h" -isystem "$W/sdk/ravyn" $INC -fsyntax-only "$f" 2>&1 | grep -m1 "error")
	echo "$(basename "$f"): ${r:-ok}" | sed "s|$S/||g" | cut -c1-260
done

#!/bin/sh
# keychaincheck (tests/keychaincheck.c, Mach-O) on FreeBSD, after securityd/build.sh: sh tests/build-keychaincheck.sh OUTDIR   (OUTDIR of securityd/build.sh)
set -e
H="$(cd "$(dirname "$0")/.." && pwd)"; O="${1:?the output of securityd/build.sh}"; W="${SDK_WORK:-/root/oss}"; S="$H/upstream/apple-Security"
LLVM=$(ls -d /usr/local/llvm2* | tail -1); RES=$(ls -d $LLVM/lib/clang/*/include | tail -1)
mkdir -p "$O/tests"
$LLVM/bin/clang --target=x86_64-apple-macosx14.0 -D__DARWIN_ONLY_UNIX_CONFORMANCE=1 -nostdinc -isystem "$RES" -isystem "$W/sdk/usr/include" -include "$H/compat/prelude.h" -Wno-everything -Werror=implicit-function-declaration -fblocks -O1 \
	-I"$H/compat" -I"$O/hdr" -I"$S/header_symlinks/macOS" -I"$S/header_symlinks" -I"$S/base" -c "$H/tests/keychaincheck.c" -o "$O/tests/keychaincheck.o"
$LLVM/bin/ld64.lld -arch x86_64 -platform_version macos 14.0 14.0 -undefined dynamic_lookup -o "$O/tests/keychaincheck" "$O/tests/keychaincheck.o" -L"$H/darwin-tbd" -lSystem "$O/fw/CoreFoundation.tbd" "$O/fw/Security.tbd"
echo "built $O/tests/keychaincheck"

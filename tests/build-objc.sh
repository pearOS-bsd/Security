#!/bin/sh
# The Objective-C test programs (Mach-O) on FreeBSD, after ../build.sh: sh tests/build-objc.sh OUTDIR [name...]   (default: httpsfetch)
set -e
H="$(cd "$(dirname "$0")/.." && pwd)"; O="${1:?the output of build.sh}"; shift; W="${SDK_WORK:-/root/oss}"; S="$H/upstream/apple-Security"
RES=$(ls -d /usr/local/llvm*/lib/clang/*/include 2>/dev/null | tail -1); LD=$(ls /usr/local/llvm*/bin/ld64.lld | tail -1)
mkdir -p "$O/tests"
for p in ${@:-httpsfetch}; do
	clang --target=x86_64-apple-macosx14.0 -D__DARWIN_ONLY_UNIX_CONFORMANCE=1 -nostdinc -isystem "$RES" -isystem "$W/sdk/usr/include" -x objective-c -fobjc-runtime=macosx-14.0 -fobjc-arc -fblocks -O1 \
		-Wno-everything -Werror=implicit-function-declaration -include "$H/compat/prelude.h" -I"$H/compat" -I"$O/hdr" -I"$S/header_symlinks/macOS" -I"$S/header_symlinks" -I"$S/base" \
		-isystem "$O/ravyn" -isystem "$W/sdk/stubs" -c "$H/tests/$p.m" -o "$O/tests/$p.o"
	"$LD" -arch x86_64 -platform_version macos 14.0 14.0 -undefined dynamic_lookup -o "$O/tests/$p" "$O/tests/$p.o" -L"$H/darwin-tbd" -lSystem "$O/fw/CoreFoundation.tbd" "$O/fw/Foundation.tbd" "$O/fw/libobjc.tbd"
done

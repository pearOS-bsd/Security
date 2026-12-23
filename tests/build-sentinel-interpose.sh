#!/bin/sh
# tests/sentinel-interpose.c as a Mach-O dylib on FreeBSD: sh tests/build-sentinel-interpose.sh OUTDIR   (OUTDIR of securityd/build.sh)
set -e
H="$(cd "$(dirname "$0")/.." && pwd)"; O="${1:?the output of securityd/build.sh}"; W="${SDK_WORK:-/root/oss}"
LLVM=$(ls -d /usr/local/llvm2* | tail -1); RES=$(ls -d $LLVM/lib/clang/*/include | tail -1)
mkdir -p "$O/tests"
$LLVM/bin/clang --target=x86_64-apple-macosx14.0 -D__DARWIN_ONLY_UNIX_CONFORMANCE=1 -nostdinc -isystem "$RES" -isystem "$W/sdk/usr/include" -Wno-everything -O1 -c "$H/tests/sentinel-interpose.c" -o "$O/tests/sentinel-interpose.o"
$LLVM/bin/ld64.lld -arch x86_64 -platform_version macos 14.0 14.0 -dylib -install_name /usr/local/lib/pear-sentinel-interpose.dylib -undefined dynamic_lookup -o "$O/tests/sentinel-interpose.dylib" "$O/tests/sentinel-interpose.o" -L"$H/darwin-tbd" -lSystem
echo "built $O/tests/sentinel-interpose.dylib"

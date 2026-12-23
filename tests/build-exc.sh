#!/bin/sh
# exctest (Objective-C) and exctest-cxx (C++), Mach-O on FreeBSD, after build.sh: sh tests/build-exc.sh OUTDIR
set -e
H="$(cd "$(dirname "$0")/.." && pwd)"; O="${1:?the output of build.sh}"; W="${SDK_WORK:-/root/oss}"; S="$H/upstream/apple-Security"; I="$W/sdk/usr/include"
RES=$(ls -d /usr/local/llvm*/lib/clang/*/include 2>/dev/null | tail -1); LD=$(ls /usr/local/llvm*/bin/ld64.lld | tail -1)
. "$H/flags.sh"; mkdir -p "$O/tests"
OCF="$T -x objective-c -fobjc-runtime=macosx-14.0 -fobjc-arc -fobjc-exceptions -fblocks -O0 -g0 -Wno-everything -include $H/compat/prelude.h -include $H/compat/objc/pear_foundation_compat.h -isystem $H/compat/objc -isystem $O/ravyn $INC"
clang $OCF -c "$H/tests/exctest.m" -o "$O/tests/exctest.o"
"$LD" -arch x86_64 -platform_version macos 14.0 14.0 -undefined dynamic_lookup -o "$O/tests/exctest" "$O/tests/exctest.o" -L"$H/darwin-tbd" -lSystem "$O/fw/CoreFoundation.tbd" "$O/fw/Foundation.tbd" "$O/fw/libobjc.tbd"
clang $T -x c++ -fexceptions -nostdinc++ -O0 -g0 -Wno-everything -c "$H/tests/exctest-cxx.cpp" -o "$O/tests/exctest-cxx.o"
"$LD" -arch x86_64 -platform_version macos 14.0 14.0 -undefined dynamic_lookup -o "$O/tests/exctest-cxx" "$O/tests/exctest-cxx.o" -L"$H/darwin-tbd" -lSystem
echo built exctest exctest-cxx

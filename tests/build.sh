#!/bin/sh
# The test programs (Mach-O) on FreeBSD, after ../build.sh: sh tests/build.sh OUTDIR
set -e
H="$(cd "$(dirname "$0")/.." && pwd)"; O="${1:?the output of build.sh}"; W="${SDK_WORK:-/root/oss}"; S="$H/upstream/apple-Security"
RES=$(ls -d /usr/local/llvm*/lib/clang/*/include 2>/dev/null | tail -1); LD=$(ls /usr/local/llvm*/bin/ld64.lld | tail -1)
mkdir -p "$O/tests"
for p in trusteval secexperiment tsettings keychain kcycle kmatrix dylibdump aksprobe symprobe objcdump xpcping xpcserve symcheck sqlbusy portrecv; do
	clang --target=x86_64-apple-macosx14.0 -D__DARWIN_ONLY_UNIX_CONFORMANCE=1 -nostdinc -isystem "$RES" -isystem "$W/sdk/usr/include" -include "$H/compat/prelude.h" -Wno-everything -Werror=implicit-function-declaration -fblocks -O1 \
		-I"$H/compat" -I"$O/hdr" -I"$S/header_symlinks/macOS" -I"$S/header_symlinks" -I"$S/base" -c "$H/tests/$p.c" -o "$O/tests/$p.o"
	"$LD" -arch x86_64 -platform_version macos 14.0 14.0 -undefined dynamic_lookup -o "$O/tests/$p" "$O/tests/$p.o" -L"$H/darwin-tbd" -lSystem "$O/fw/CoreFoundation.tbd" "$O/fw/Security.tbd" "$O/fw/libsqlite3.tbd"
done
ls "$O/tests" | grep -v '\.o$'

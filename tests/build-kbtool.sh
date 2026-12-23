#!/bin/sh
# kbtool (src/securityd/keybag.c + tests/kbtool.c) as a Mach-O program on FreeBSD, after build.sh: sh tests/build-kbtool.sh OUTDIR
set -e
H="$(cd "$(dirname "$0")/.." && pwd)"; O="${1:?the output of build.sh}"; W="${SDK_WORK:-/root/oss}"; S="$H/upstream/apple-Security"; I="$W/sdk/usr/include"
RES=$(ls -d /usr/local/llvm*/lib/clang/*/include 2>/dev/null | tail -1); LD=$(ls /usr/local/llvm*/bin/ld64.lld | tail -1)
mkdir -p "$O/tests"; rm -f "$O"/tests/kbtool-*.o
for f in "${KEYBAG_C:-$H/src/securityd/keybag.c}" "$H/tests/kbtool.c"; do
	clang --target=x86_64-apple-macosx14.0 -D__DARWIN_ONLY_UNIX_CONFORMANCE=1 -nostdinc -isystem "$RES" -isystem "$I" -include "$H/compat/prelude.h" -Wno-everything -fblocks -O1 \
		-I"$H/compat" -I"$O/hdr" -I"$S/securityd/src" -I"$S/header_symlinks" -I"$S/base" -c "$f" -o "$O/tests/kbtool-$(basename $f .c).o"
done
"$LD" -arch x86_64 -platform_version macos 14.0 14.0 -undefined dynamic_lookup -o "$O/tests/kbtool" "$O"/tests/kbtool-*.o -L"$H/darwin-tbd" -lSystem
echo built kbtool

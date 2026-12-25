#!/bin/sh
# sh build.sh OUT ROOT -> OUT/Security: the two SecTask calls, for a root without the dyld cache (ROOT holds our libSystem and CoreFoundation)
set -e
H="$(cd "$(dirname "$0")" && pwd)"; O="$1"; R="$2"; mkdir -p "$O"
CC="${CC:-/usr/local/llvm21/bin/clang}"; LD64="${LD64:-/usr/local/llvm21/bin/ld64.lld}"
$CC --target=x86_64-apple-macosx14.0 -O1 -ffreestanding -fno-stack-protector -fvisibility=hidden -Wall -c "$H/sectask.c" -o "$O/sectask.o"
"$LD64" -arch x86_64 -platform_version macos 14.0 14.0 -dylib -install_name /System/Library/Frameworks/Security.framework/Versions/A/Security \
	-compatibility_version 1 -current_version 1 -syslibroot "$R" -o "$O/Security" "$O/sectask.o" \
	"$R/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation" "$R/usr/lib/libSystem.B.dylib"

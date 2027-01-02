#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# OpenDirectory.framework (with CFOpenDirectory inside) for a root without the dyld cache.
#   sh opendirectory/build.sh ROOT        (ROOT holds our libSystem and CoreFoundation; the framework is installed in it)
# On a Mac, for the differential tests, ROOT=OUT and MAC=1 build the same sources against the system (test.sh).
set -e
H="$(cd "$(dirname "$0")" && pwd)"; R="$1"; [ -n "$R" ] || { sed -n 3,5p "$0"; exit 1; }
O="$R/System/Library/Frameworks/OpenDirectory.framework"; C="$O/Versions/A/Frameworks/CFOpenDirectory.framework"
ID=/System/Library/Frameworks/OpenDirectory.framework/Versions/A/OpenDirectory
CID=/System/Library/Frameworks/OpenDirectory.framework/Versions/A/Frameworks/CFOpenDirectory.framework/Versions/A/CFOpenDirectory
mkdir -p "$C/Versions/A" "$O/Versions/A"
T="$(mktemp -d)"
if [ -n "$MAC" ]; then
	clang -fblocks -O1 -w -fno-objc-arc -dynamiclib -install_name $CID -compatibility_version 1.0 -current_version 1.0 -o "$C/Versions/A/CFOpenDirectory" "$H/CFOpenDirectory.m" "$H/constants.c" -framework CoreFoundation -lobjc
	clang -O1 -w -dynamiclib -install_name $ID -compatibility_version 1.0 -current_version 1.0 -o "$O/Versions/A/OpenDirectory" "$H/OpenDirectory.c" -framework CoreFoundation -Wl,-reexport_library,"$C/Versions/A/CFOpenDirectory"
else
	CC="${CC:-/usr/local/llvm21/bin/clang}"; LD64="${LD64:-/usr/local/llvm21/bin/ld64.lld}"
	for f in CFOpenDirectory.m constants.c OpenDirectory.c; do $CC --target=x86_64-apple-macosx14.0 -fobjc-runtime=macosx-14.0 -fno-objc-arc -fblocks -O1 -ffreestanding -fno-builtin -fno-stack-protector -fvisibility=hidden -Wall -c "$H/$f" -o "$T/${f%.*}.o"; done
	CF="$R/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"
	L="-arch x86_64 -platform_version macos 14.0 14.0 -dylib -compatibility_version 1.0 -current_version 1.0 -syslibroot $R"
	# blocks, xpc and dispatch come from libSystem
	"$LD64" $L -install_name $CID -o "$C/Versions/A/CFOpenDirectory" "$T/CFOpenDirectory.o" "$T/constants.o" "$CF" "$R/usr/lib/libobjc.A.dylib" "$R/usr/lib/libSystem.B.dylib"
	"$LD64" $L -install_name $ID -o "$O/Versions/A/OpenDirectory" "$T/OpenDirectory.o" -reexport_library "$C/Versions/A/CFOpenDirectory" "$CF" "$R/usr/lib/libSystem.B.dylib"
fi
rm -rf "$T"
ln -sfn A "$C/Versions/Current"; ln -sfn Versions/Current/CFOpenDirectory "$C/CFOpenDirectory"
ln -sfn A "$O/Versions/Current"; ln -sfn Versions/Current/OpenDirectory "$O/OpenDirectory"; ln -sfn Versions/Current/Frameworks "$O/Frameworks"
echo "built $O"

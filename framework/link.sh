#!/bin/sh
# link the objects of framework/build.sh:  sh framework/link.sh OUTDIR LD64
# the dylib exports the names of the Mac's Security.framework (mac-exports-26.7.2.txt) that are defined here; OUTDIR/missing.txt names the rest
F="$(cd "$(dirname "$0")" && pwd)"; H="$(dirname "$F")"; O="$1"; LD="${2:-$(ls /usr/local/llvm2*/bin/ld64.lld | tail -1)}"; NM="${LD%ld64.lld}llvm-nm"
$NM --defined-only --extern-only --format=just-symbols "$O"/o/*.o 2>/dev/null | grep '^_' | sort -u > "$O/defined.txt"
LC_ALL=C sort -u "$F/mac-exports-26.7.2.txt" > "$O/mac.txt"; LC_ALL=C sort -u "$O/defined.txt" -o "$O/defined.txt"
LC_ALL=C comm -12 "$O/mac.txt" "$O/defined.txt" > "$O/exports.txt"
LC_ALL=C comm -23 "$O/mac.txt" "$O/defined.txt" > "$O/missing.txt"
LC_ALL=C sort -u "$F/mac-imported-26.7.2.txt" | LC_ALL=C comm -12 - "$O/missing.txt" > "$O/missing-imported.txt"
echo "exports of the Mac: $(wc -l < "$O/mac.txt" | tr -d ' '), defined here: $(wc -l < "$O/exports.txt" | tr -d ' '), missing: $(wc -l < "$O/missing.txt" | tr -d ' ') (of them imported by the Mac's other libraries: $(wc -l < "$O/missing-imported.txt" | tr -d ' '))"
[ -z "$COUNT" ] || exit 0
mkdir -p "$O/fw"
stub() { printf -- "--- !tapi-tbd\ntbd-version:     4\ntargets:         [ x86_64-macos ]\ninstall-name:    '%s'\ncurrent-version: 1\nexports:\n  - targets:         [ x86_64-macos ]\n    symbols:         []\n...\n" "$2" > "$O/fw/$1.tbd"; }
L=""
# The libraries of the Mac's framework that ours binds names from (dyld cache of macOS 26.7.2: libCoreEntitlements, AppleKeyStore, libMobileGestalt,
# libDiagnosticMessagesClient, CoreAnalytics, OSAnalytics, AppleFSCompression), and libcrypto for the ASN.1 calls of the published CSP (the Mac's
# framework has them built in).
for p in CoreFoundation:/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation \
	Foundation:/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation IOKit:/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit \
	libsqlite3:/usr/lib/libsqlite3.dylib libz:/usr/lib/libz.1.dylib libobjc:/usr/lib/libobjc.A.dylib libc++:/usr/lib/libc++.1.dylib libbsm:/usr/lib/libbsm.0.dylib \
	libcoretls:/usr/lib/libcoretls.dylib libcoretls_cfhelpers:/usr/lib/libcoretls_cfhelpers.dylib libpam:/usr/lib/libpam.2.dylib libxar:/usr/lib/libxar.1.dylib \
	libCoreEntitlements:/usr/lib/libCoreEntitlements.dylib libMobileGestalt:/usr/lib/libMobileGestalt.dylib \
	libDiagnosticMessagesClient:/usr/lib/libDiagnosticMessagesClient.dylib libcrypto:/usr/lib/libcrypto.46.dylib \
	AppleKeyStore:/System/Library/PrivateFrameworks/AppleKeyStore.framework/Versions/A/AppleKeyStore \
	AppleFSCompression:/System/Library/PrivateFrameworks/AppleFSCompression.framework/Versions/A/AppleFSCompression \
	CoreAnalytics:/System/Library/PrivateFrameworks/CoreAnalytics.framework/Versions/A/CoreAnalytics \
	OSAnalytics:/System/Library/PrivateFrameworks/OSAnalytics.framework/Versions/A/OSAnalytics; do
	n=${p%%:*}; stub "$n" "${p#*:}"; L="$L $O/fw/$n.tbd"
done
# weak on the Mac too (CoreServices), or only behind a class check (ProtocolBuffer, a closed library)
for p in CoreServices:/System/Library/Frameworks/CoreServices.framework/Versions/A/CoreServices \
	ProtocolBuffer:/System/Library/PrivateFrameworks/ProtocolBuffer.framework/Versions/A/ProtocolBuffer; do
	n=${p%%:*}; stub "$n" "${p#*:}"; L="$L -weak_library $O/fw/$n.tbd"
done
"$LD" -arch x86_64 -platform_version macos 14.0 26.7 -dylib -install_name "${NAME:-/System/Library/Frameworks/Security.framework/Versions/A/Security}" \
	-compatibility_version 1 -current_version 61901.160.44 -undefined dynamic_lookup -exported_symbols_list "${EXPORTS:-$O/exports.txt}" $LDEXTRA \
	-o "$O/Security" ${OBJS:-"$O"/o/*.o} -L"$H/darwin-tbd" -lSystem $L && echo "built $O/Security"

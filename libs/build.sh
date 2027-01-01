#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# The closed libraries Security.framework loads, which on the Mac are in the dyld shared cache, with Apple's install names.
#   sh libs/build.sh FWOUT OUT      FWOUT: the output of framework/build.sh (its flags and header tree are used); OUT: a root (usr/lib, System/Library)
set -e
H="$(cd "$(dirname "$0")/.." && pwd)"; B="$(cd "${1:?}" && pwd)"; D="$(mkdir -p "${2:?}" && cd "${2:?}" && pwd)"; W="${SDK_WORK:-/root/oss}"
. "$B/env.sh"
LD="${CC%clang}ld64.lld"
T_="$D/obj"; mkdir -p "$T_/inc"; cp -R "$W/xnu/EXTERNAL_HEADERS/CoreEntitlements" "$T_/inc/"
tbd() { printf -- "--- !tapi-tbd\ntbd-version:     4\ntargets:         [ x86_64-macos ]\ninstall-name:    '%s'\ncurrent-version: 1\nexports:\n  - targets:         [ x86_64-macos ]\n    symbols:         [ %s ]\n...\n" "$2" "$3" > "$T_/$1.tbd"; }
tbd CoreFoundation /System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation ""
tbd IOKit /System/Library/Frameworks/IOKit.framework/Versions/A/IOKit ""
tbd CoreAnalytics /System/Library/PrivateFrameworks/CoreAnalytics.framework/Versions/A/CoreAnalytics _AnalyticsSendEventLazy
# lib NAME INSTALL-NAME VERSION libraries...
lib() {
	n=$1; i=$2; v=$3; shift 3
	$CC $T $C_INC -std=gnu11 -fblocks -O1 -fvisibility=hidden -Wall -Wno-deprecated-declarations -Wno-nullability-completeness -Werror=implicit-function-declaration \
		-I"$T_/inc" -I"$B/hdr" -c "$H/libs/$n.c" -o "$T_/$n.o"
	libs=""; for l in "$@"; do libs="$libs $T_/$l.tbd"; done
	mkdir -p "$D$(dirname "$i")"
	"$LD" -arch x86_64 -platform_version macos 14.0 26.7 -dylib -install_name "$i" -compatibility_version 1 -current_version "$v" \
		-undefined dynamic_lookup -o "$D$i" "$T_/$n.o" -L"$H/darwin-tbd" -lSystem $libs
	case $i in *.framework/Versions/A/*)
		f="$D${i%/Versions/A/*}"; ln -sfn A "$f/Versions/Current"; ln -sfn "Versions/Current/${i##*/}" "$f/${i##*/}" ;;
	esac
	echo "built $i"
}
lib coreentitlements /usr/lib/libCoreEntitlements.dylib 1 CoreFoundation
lib mobilegestalt /usr/lib/libMobileGestalt.dylib 1 CoreFoundation IOKit
lib coreanalytics /System/Library/PrivateFrameworks/CoreAnalytics.framework/Versions/A/CoreAnalytics 1 CoreFoundation
lib diagnosticmessages /usr/lib/libDiagnosticMessagesClient.dylib 1 CoreFoundation CoreAnalytics
lib osanalytics /System/Library/PrivateFrameworks/OSAnalytics.framework/Versions/A/OSAnalytics 1 CoreFoundation
lib applefscompression /System/Library/PrivateFrameworks/AppleFSCompression.framework/Versions/A/AppleFSCompression 1 CoreFoundation
lib applekeystore /System/Library/PrivateFrameworks/AppleKeyStore.framework/Versions/A/AppleKeyStore 1 IOKit

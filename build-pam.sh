#!/bin/sh
# Apple's pam_opendirectory (upstream/apple-pam_modules), the module of the PAM stack "checkpw" (/etc/pam.d/checkpw: checkpw(), authd's password check), as a
# Mach-O bundle built on FreeBSD like authd.  It asks OpenDirectory.framework, which asks opendirectoryd (d/darwin/opendirectoryd) for the password.
#   sh build.sh OUT && sh build-pam.sh OUT      (build.sh makes the header tree)
set -e
H="$(cd "$(dirname "$0")" && pwd)"; O="${1:-$H/out}"; W="${SDK_WORK:-/root/oss}"; I="$W/sdk/usr/include"; S="$H/upstream/apple-Security"
RES=$(ls -d /usr/local/llvm*/lib/clang/*/include 2>/dev/null | tail -1); LD=$(ls /usr/local/llvm*/bin/ld64.lld 2>/dev/null | tail -1); CC="${CC:-clang}"
[ -d "$O/hdr" ] && [ -d "$O/fw" ] || { echo "run build.sh $O first"; exit 1; }
. "$H/flags.sh"
P="$H/upstream/apple-pam_modules"; PO="$O/pam-o"; rm -rf "$PO"; mkdir -p "$PO"
PCF="$T -fblocks -O1 -Wno-everything -Werror=implicit-function-declaration -Werror=int-conversion -include $H/compat/prelude.h -I$H/compat/pam -I$H/upstream/apple-OpenPAM/include -I$P/common $INC"
$CC $PCF -std=gnu11 -include stdlib.h -include string.h -include ctype.h -c "$P/common/Common.c" -o "$PO/Common.o"
# Apple passes a long as the data pointer of pam_set_data
$CC $PCF -x objective-c -fobjc-runtime=macosx-14.0 -fobjc-arc -include stdlib.h -include string.h -include stdbool.h -Wno-error=int-conversion -c "$P/modules/pam_opendirectory/pam_opendirectory.m" -o "$PO/pam_opendirectory.o"
stub() { printf -- "--- !tapi-tbd\ntbd-version:     4\ntargets:         [ x86_64-macos ]\ninstall-name:    '%s'\ncurrent-version: 1\nexports:\n  - targets:         [ x86_64-macos ]\n    symbols:         []\n...\n" "$2" > "$O/fw/$1.tbd"; }
stub OpenDirectory /System/Library/Frameworks/OpenDirectory.framework/Versions/A/OpenDirectory
stub libpam /usr/lib/libpam.2.dylib
# NOFOUNDATION=1: for a root without the dyld cache, which has no Foundation.framework (the NSNumber the module asks is in our CoreFoundation)
FOUNDATION="$O/fw/Foundation.tbd"; [ -z "$NOFOUNDATION" ] || FOUNDATION=""
"$LD" -arch x86_64 -platform_version macos 14.0 14.0 -dylib -undefined dynamic_lookup -install_name /usr/lib/pam/pam_opendirectory.so.2 -compatibility_version 1.0 -current_version 1.0 \
	-o "$O/pam_opendirectory.so.2" "$PO"/*.o -L"$H/darwin-tbd" -lSystem "$O/fw/CoreFoundation.tbd" "$O/fw/OpenDirectory.tbd" "$O/fw/libpam.tbd" $FOUNDATION "$O/fw/libobjc.tbd"
# pam_permit (Apple's OpenPAM): libpam completes a stack from /etc/pam.d/other; FreeBSD's file names pam_permit for session and password, and without the module pam_start fails
$CC $PCF -std=gnu11 -c "$H/upstream/apple-OpenPAM/modules/pam_permit/pam_permit.c" -o "$O/pam_permit.o"
"$LD" -arch x86_64 -platform_version macos 14.0 14.0 -dylib -undefined dynamic_lookup -install_name /usr/lib/pam/pam_permit.so.2 -compatibility_version 1.0 -current_version 1.0 \
	-o "$O/pam_permit.so.2" "$O/pam_permit.o" -L"$H/darwin-tbd" -lSystem "$O/fw/libpam.tbd"
# pam_deny (Apple's OpenPAM): /etc/pam.d/other of the Mac (Security/pam.d/other) names it
$CC $PCF -std=gnu11 -c "$H/upstream/apple-OpenPAM/modules/pam_deny/pam_deny.c" -o "$O/pam_deny.o"
"$LD" -arch x86_64 -platform_version macos 14.0 14.0 -dylib -undefined dynamic_lookup -install_name /usr/lib/pam/pam_deny.so.2 -compatibility_version 1.0 -current_version 1.0 \
	-o "$O/pam_deny.so.2" "$O/pam_deny.o" -L"$H/darwin-tbd" -lSystem "$O/fw/libpam.tbd"
# the other modules of the Mac's su and login stacks (/etc/pam.d/su, login): root passes su, the admin group, pam_nologin, the utmpx records and launchd's session
for m in pam_group pam_launchd pam_nologin pam_rootok pam_uwtmp; do
	x=; [ $m = pam_launchd ] && x="-Wno-error=implicit-function-declaration -include mach/mach.h -include $W/launchd/liblaunch/vproc_priv.h"
	$CC $PCF -std=gnu11 -include stdlib.h -include string.h -idirafter "$W/launchd/liblaunch" -idirafter "$W/Libc/include" $x -c "$P/modules/$m/$m.c" -o "$PO/$m.one" || exit 1
	"$LD" -arch x86_64 -platform_version macos 14.0 14.0 -dylib -undefined dynamic_lookup -install_name /usr/lib/pam/$m.so.2 -compatibility_version 1.0 -current_version 1.0 \
		-o "$O/$m.so.2" "$PO/$m.one" -L"$H/darwin-tbd" -lSystem "$O/fw/libpam.tbd"
done
echo "built $O/pam_opendirectory.so.2 $O/pam_permit.so.2, pam_deny.so.2 and pam_{group,launchd,nologin,rootok,uwtmp}.so.2"

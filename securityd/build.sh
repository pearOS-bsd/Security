#!/bin/sh
# Apple's legacy securityd (com.apple.SecurityServer, file keychains) from upstream/apple-Security (Security-61901.120.67) as a Mach-O daemon, built on
# FreeBSD without a Mac: clang++ for x86_64-apple-macosx + libc++ headers + ld64.lld, like build.sh does for trustd.
#   sh securityd/build.sh [OUTDIR]     SDK_WORK (default /root/oss) = where dyld/tools/sdk was run
#   SURVEY=1 sh securityd/build.sh     only compile every file on its own and list what stops
set -e
H="$(cd "$(dirname "$0")/.." && pwd)"; O="${1:-$H/out-securityd}"; W="${SDK_WORK:-/root/oss}"; I="$O/sdk/usr/include"
# our copy of the header tree with the private and Mach headers that securityd's C++ needs on top (dyld checked out next to this repository; DYLD= another place)
mkdir -p "$O"; rm -rf "$O/sdk"; cp -R "$W/sdk" "$O/sdk"; sh "${DYLD:-$H/../dyld}/tools/sdk/extend-sdk.sh" "$W" "$I"
S="$H/upstream/apple-Security"; X="$S/OSX"
LLVM=$(ls -d /usr/local/llvm2* 2>/dev/null | tail -1); RES=$(ls -d $LLVM/lib/clang/*/include | tail -1); LD=$LLVM/bin/ld64.lld; CC="${CC:-$LLVM/bin/clang}"; CXX="${CXX:-$LLVM/bin/clang++}"
mkdir -p "$O/o" "$O/hdr" "$O/mig" "$O/fw"; [ -z "$FORCE" ] || rm -f "$O"/o/*.o
# the include folders of the framework (Apple makes them with header copies; here: links)
HD="$O/hdr"; rm -rf "$HD"; mkdir -p "$HD/Security" "$HD/bsm" "$HD/kern"
for l in cdsa_utilities cdsa_client cdsa_plugin cdsa_utils filedb codesigning keychain cryptkit comcryption asn1 pkcs12 smime; do ln -sfn "$X/libsecurity_$l/lib" "$HD/security_$l"; done
ln -sfn "$X/libsecurityd/lib" "$HD/securityd_client"
mkdir -p "$HD/security_utilities"; for f in "$X"/libsecurity_utilities/lib/*.h "$X"/utilities/debugging.h "$X"/utilities/simulatecrash_assert.h "$S"/header_symlinks/macOS/security_utilities/*.h; do ln -sf "$f" "$HD/security_utilities/$(basename $f)"; done
for f in "$S"/header_symlinks/macOS/Security/*.h "$S"/header_symlinks/Security/*.h "$S"/base/*.h "$S"/cssm/*.h "$X"/libsecurity_*/lib/*.h "$X"/sec/Security/*.h; do [ -e "$HD/Security/$(basename $f)" ] || ln -s "$f" "$HD/Security/$(basename $f)"; done
# IOKit power headers: IOKitUser (open source, in the IOKit repository), copied to IOKITUSER; the message codes from xnu
IU="${IOKITUSER:-/root/securityd/iokituser}"; mkdir -p "$HD/IOKit/pwr_mgt"; for f in "$IU"/pwr_mgt.subproj/*.h; do ln -sf "$f" "$HD/IOKit/pwr_mgt/$(basename $f)"; done
ln -sf "$IU/IOKitLib.h" "$HD/IOKit/IOKitLib.h"; for f in pwr_mgt/IOPMLibDefs.h pwr_mgt/IOPM.h IOMessage.h IOReturn.h; do [ -f "$W/xnu/iokit/IOKit/$f" ] && ln -sf "$W/xnu/iokit/IOKit/$f" "$HD/IOKit/$f"; done
cp "$W"/xnu/bsd/bsm/*.h "$I"/bsm/*.h "$H"/upstream/openbsm/bsm/*.h "$H"/securityd/compat/bsm/*.h "$HD/bsm/" 2>/dev/null || true
ln -sfn "$W/xnu/osfmk/device" "$HD/device"
mkdir -p "$HD/servers" "$HD/System/sys" "$HD/libDER" "$HD/IOKit/ps"; ln -sf "$W/launchd/liblaunch/bootstrap.h" "$HD/servers/bootstrap.h"; ln -sf "$H/securityd/compat/servers/bootstrap_defs.h" "$HD/servers/"
ln -sfn "$I/corecrypto" "$HD/corecrypto"; ln -sfn "$W/Libinfo/rpc.subproj" "$HD/rpc"; mkdir -p "$HD/mach-o" "$HD/IOKit/storage" "$O/mach_pub/servers"; ln -sf "$W/cctools/include/mach-o/arch.h" "$HD/mach-o/arch.h"; ln -sf "$W"/IOStorageFamily/*.h "$HD/IOKit/storage/"; ln -sf "$W/xnu/libsyscall/mach/servers/netname_defs.h" "$O/mach_pub/servers/"
for f in notify.h notify_keys.h; do ln -sf "$W/Libnotify/$f" "$HD/$f"; done; ln -sf "$X/utilities/SecCoreAnalytics.h" "$S/keychain/headers/SecItemFetchOutOfBandPriv.h" "$HD/Security/"; ln -sfn "$S/keychain/SecureObjectSync" "$HD/Security/SecureObjectSync"
ln -sf "$W/xnu/bsd/sys/fileport.h" "$HD/System/sys/fileport.h"; cp /usr/local/include/sqlite3.h /usr/local/include/sqlite3ext.h "$HD/"
cp "$H"/upstream/apple-libDER/libDER/*.h "$HD/libDER/"; [ -f "$HD/libDER/DERItem.h" ] || printf "#pragma once\n#include <libDER/libDER.h>\n" > "$HD/libDER/DERItem.h"; cp "$W"/Libinfo/membership.subproj/*.h "$S/trust/headers/SecAppleCorporateAnchors.h" "$S/keychain/headers/SecItemFetchOutOfBandPriv.h" "$HD/"; cp "$S/trust/headers/SecAppleCorporateAnchors.h" "$HD/Security/"; for f in "$IU"/ps.subproj/*.h; do ln -sf "$f" "$HD/IOKit/ps/$(basename $f)"; done
for f in "$W"/xnu/iokit/IOKit/*.h; do [ -e "$HD/IOKit/$(basename $f)" ] || ln -s "$f" "$HD/IOKit/$(basename $f)"; done
# the dtrace probes of securityd.d as empty macros (no dtrace here): SECURITYD_<PROBE>(...) and SECURITYD_<PROBE>_ENABLED()
sed -n "s/^[[:space:]]*probe[[:space:]]*\([A-Za-z0-9_]*\)(.*/\1/p" "$S/securityd/src/securityd.d" | while read n; do u=$(echo "$n" | tr a-z A-Z); echo "#define SECURITYD_$u(...)"; echo "#define SECURITYD_${u}_ENABLED() 0"; done > "$HD/securityd_dtrace.h"
cp "$W"/xnu/osfmk/kern/cs_blobs.h "$HD/kern/" 2>/dev/null || true
# the public Mach headers: the SDK tree holds the _kernelrpc_ flavour of mach_port, mach_vm, task, thread_act, vm_map (libsyscall's); user code needs the public names
MP="$O/mach_pub/mach"; mkdir -p "$MP"
for n in mach_port mach_vm task thread_act vm_map; do
	cc -E -x c -undef -D__MIGCOM__ -D__x86_64__ -D__LP64__ -DKERNEL_USER=1 -DLIBSYSCALL_INTERFACE=1 -DMACH_KERNEL_PRIVATE=0 -nostdinc -I"$I" -I"$W/xnu/osfmk" "$W/xnu/osfmk/mach/$n.defs" 2>/dev/null | (cd "$O/mig" && "$W/build/mig/migcom" -header "$MP/$n.h" -user /dev/null -server /dev/null -sheader /dev/null >/dev/null 2>&1) || echo "mig failed: $n"
done
T="--target=x86_64-apple-macosx14.0 -D__DARWIN_UNIX03=1 -D__DARWIN_64_BIT_INO_T=1 -D__DARWIN_VERS_1050=1 -D__DARWIN_ONLY_UNIX_CONFORMANCE=1 -D__DARWIN_ONLY_64_BIT_INO_T=1 -D__DARWIN_ONLY_VERS_1050=1 -DXNU_PLATFORM_MacOSX"
XX="$T -std=gnu++17 -nostdinc -nostdinc++ -isystem $W/llvm-libcxx/libcxx/include -isystem $W/libcxx-cfg -isystem $W/llvm-libcxx/libcxxabi/include -isystem $RES -isystem $I"
XX="$XX -include $H/securityd/compat/prelude++.h -include $W/xnu/osfmk/mach/notify.h"	# the SDK copy of notify.h is the MIG user header: the MACH_NOTIFY_* codes come from xnu
INC="-I$O/mach_pub -I$H/securityd/compat -I$HD -I$H/compat -I$X/libsecurity_utilities/lib -I$X/libsecurity_cdsa_utilities/lib -I$X/libsecurity_cssm/lib -I$X/libsecurityd/lib -I$X/libsecurity_codesigning/lib -I$X/libsecurity_transform/lib -I$S/securityd/src -I$S -I$X -I$X/sec -I$X/utilities -I$S/base -I$S/header_symlinks/macOS -I$O/mig -I$W/launchd/liblaunch -isystem $W/sdk/stubs"
DEFS="-DSECURITYD=1 -DNDEBUG=1 $EXTRA_DEFS"
printf "CXX=%s\nXX=\"%s\"\nDEFS=\"%s\"\nINC=\"%s\"\n" "$CXX" "$XX" "$DEFS" "$INC" > "${FLAGS_OUT:-/dev/null}"
cxx_one() { [ -z "$FORCE" ] && [ -f "$O/o/$(echo "${1#$S/}" | sed "s#^$H/##" | tr / _).o" ] && return 0; case "$1" in *.c) c_one "$1"; return;; esac; oo=""; case "$1" in */seccfobject.cpp) oo="-x objective-c++";; */securityd/src/main.cpp) oo="-Dgetppid=pearos_getppid -include $H/securityd/compat/pearos_ppid.h";; "$O"/mig/ucspServer.cpp) oo="-include $O/mig/mig_c.h";; esac; o="$O/o/$(echo "${1#$S/}" | sed "s#^$H/##" | tr '/' '_').o"; $CXX $XX $oo $DEFS -fblocks -O1 -g0 -Wno-everything $INC -c "$1" -o "$o" 2>"$o.log" || { echo "FAILED ${1#$S/}: $(grep -m2 error: "$o.log" | cut -c1-220)"; return 1; }; rm -f "$o.log"; }
# (pcscmonitor.cpp is left out: it does not match its own header in this tree, and the real securityd of macOS 26 has no PCSCMonitor class)
# MIG: the client interface (ucsp, ucsp_old, ucspNotify) and the server of securityd, as Xcode's build rules make them (C++ sources)
gen_mig() {	# defs-file
	n=$(basename "$1" .defs)
	cc -E -x c -undef -D__MIGCOM__ -D__x86_64__ -D__LP64__ -DKERNEL_USER=0 --target=x86_64-apple-macosx14.0 -nostdinc -I"$X/libsecurityd/mig" -I"$I" -I"$W/xnu/osfmk" -I"$HD" -I"$O/mach_pub" "$1" 2>/dev/null | (cd "$O/mig" && "$W/build/mig/migcom" -novouchers -header $n.h -user ${n}User.$([ $n = self ] && echo c || echo cpp) -server ${n}Server.$([ $n = self ] && echo c || echo cpp) -sheader ${n}Server.h >/dev/null 2>"$O/mig/$n.err") || echo "mig failed: $n"
}
# netname.h (user header) and the server of the Mach notifications
cc -E -x c -undef -D__MIGCOM__ -D__x86_64__ -D__LP64__ --target=x86_64-apple-macosx14.0 -nostdinc -I"$I" -I"$W/xnu/osfmk" "$W/xnu/libsyscall/mach/servers/netname.defs" 2>/dev/null | (cd "$O/mig" && "$W/build/mig/migcom" -novouchers -header "$O/mach_pub/servers/netname.h" -user /dev/null -server /dev/null -sheader /dev/null >/dev/null 2>&1) || echo "mig failed: netname"
cc -E -x c -undef -D__MIGCOM__ -D__x86_64__ -D__LP64__ --target=x86_64-apple-macosx14.0 -nostdinc -I"$I" -I"$W/xnu/osfmk" -I"$X/libsecurity_utilities/lib" "$X/libsecurity_utilities/lib/mach_notify.defs" 2>/dev/null | (cd "$O/mig" && "$W/build/mig/migcom" -novouchers -header mach_notify.h -user /dev/null -server mach_notifyServer.c -sheader mach_notifyServer.h >/dev/null 2>&1) || echo "mig failed: mach_notify"
# the MIG output is C code.  self.defs has plain Mach types: compiled as C.  ucsp.defs uses the C++ types of ucsp_types.h: compiled as C++ with mig_external = extern "C",
# as securityd/src/transition.cpp defines it before it includes the generated header, so that the routines have C names.
printf '#define mig_external extern "C"\n' > "$O/mig/mig_c.h"; wrap_mig() { :; }
for d in "$X"/libsecurityd/mig/ucsp.defs "$X"/libsecurityd/mig/ucsp_old.defs "$S"/securityd/mig/self.defs; do gen_mig "$d"; done
c_one() { [ -z "$FORCE" ] && [ -f "$O/o/$(echo "${1#$S/}" | sed "s#^$H/##" | tr / _).o" ] && return 0; o="$O/o/$(echo "${1#$S/}" | sed "s#^$H/##" | tr '/' '_').o"; $CC $(echo "$XX" | sed 's/-nostdinc++//; s#-isystem [^ ]*libcxx[^ ]*##g; s#-isystem [^ ]*libcxxabi[^ ]*##g; s/-std=gnu++17/-std=gnu11/') $DEFS -fblocks -O1 -g0 -Wno-everything $INC -c "$1" -o "$o" 2>"$o.log" || { echo "FAILED ${1#$S/}: $(grep -m2 error: "$o.log" | cut -c1-220)"; return 1; }; rm -f "$o.log"; }
# the libraries that securityd links statically (the Mac's securityd binary imports only 81 symbols from Security.framework: CSSM_*, SecCode*, checkpw ...)
LIBSRC=" $(ls $X/utilities/*.c | grep -v SecAKSWrappers) $H/src/trustd/log.c $H/src/securityd/support.c $H/src/securityd/powerwatch.cpp $H/src/securityd/diag.cpp $H/src/securityd/keybag.c $X/libsecurity_transform/lib/c++utils.cpp"; for d in libsecurity_utilities libsecurity_cdsa_utilities libsecurity_cdsa_client libsecurityd; do LIBSRC="$LIBSRC $(ls $X/$d/lib/*.cpp $X/$d/lib/*.c 2>/dev/null | grep -v "muscle++.cpp\|powerwatch.cpp" || true)"; done
wrap_mig
fail=0
for f in ${SOURCES:-$(ls $S/securityd/src/*.cpp | grep -v pcscmonitor.cpp) $O/mig/ucspServer.cpp $O/mig/selfServer.c $O/mig/selfUser.c $O/mig/mach_notifyServer.c $(ls $H/src/securityd/*.cpp | grep -v systemkeychain_compat) $LIBSRC}; do cxx_one "$f" || fail=$((fail+1)); done
echo "failed: $fail"
[ -z "$SOURCES" ] || exit 0
[ "$fail" = 0 ] || { echo "not linked: $fail files failed"; exit 1; }
# link: one text stub per library (install name only), every symbol is looked up at run time (flat namespace), as build.sh does for trustd
stub() { printf -- "--- !tapi-tbd\ntbd-version:     4\ntargets:         [ x86_64-macos ]\ninstall-name:    '%s'\ncurrent-version: 1\nexports:\n  - targets:         [ x86_64-macos ]\n    symbols:         []\n...\n" "$2" > "$O/fw/$1.tbd"; }
stub CoreFoundation /System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation
stub Security /System/Library/Frameworks/Security.framework/Versions/A/Security
stub Foundation /System/Library/Frameworks/Foundation.framework/Versions/C/Foundation
stub IOKit /System/Library/Frameworks/IOKit.framework/Versions/A/IOKit
stub libsqlite3 /usr/lib/libsqlite3.dylib
stub libz /usr/lib/libz.1.dylib
stub libobjc /usr/lib/libobjc.A.dylib
stub libc++ /usr/lib/libc++.1.dylib
stub libbsm /usr/lib/libbsm.0.dylib
LIBS=""; for n in CoreFoundation Security Foundation IOKit libsqlite3 libz libobjc libc++ libbsm; do LIBS="$LIBS $O/fw/$n.tbd"; done
STASHER_OBJ="${STASHER_OBJ:-$O/../stasher-iface.o}"; [ -f "$STASHER_OBJ" ] || STASHER_OBJ=""
"$LD" -arch x86_64 -platform_version macos 14.0 14.0 -undefined dynamic_lookup -dead_strip -e _main -o "$O/securityd" $(ls "$O"/o/*.o | grep -v "security_systemkeychain\|systemkeychain_compat\|gensc") $STASHER_OBJ -L"$H/darwin-tbd" -lSystem $LIBS
echo "built $O/securityd"

# systemkeychain (/usr/sbin/systemkeychain: makes /Library/Keychains/System.keychain and /var/db/SystemKey), Apple's security_systemkeychain.  It links the same
# static libraries as securityd, without securityd's own objects and MIG servers.
K="$H/upstream/apple-security_systemkeychain/src"
skc=0
# the CDSA schemas (KeySchema, Schema::DBInfo), from m4 as Apple's project generates them; only systemkeychain links them
mkdir -p "$O/gensc"; for n in KeySchema Schema; do m4 "$X/libsecurity_cdsa_utilities/lib/$n.m4" > "$O/gensc/$n.cpp" && cxx_one "$O/gensc/$n.cpp" || skc=1; done
# systemkeychain.cpp includes "CoreServices/../Frameworks/CarbonCore.framework/Headers/MacErrors.h" for one classic error code: written here at build time
# (a tracked path with ".framework" looks like an Apple file to the hygiene check)
FK="$O/sk-inc"; mkdir -p "$FK/CoreServices" "$FK/Frameworks/CarbonCore.framework/Headers"
printf '#pragma once\n#include <MacTypes.h>\nenum { paramErr = -50 };\n' > "$FK/Frameworks/CarbonCore.framework/Headers/MacErrors.h"
INC="-I$FK/CoreServices -I$FK -I$H/securityd/compat/systemkeychain -I$K $INC"
for f in "$K/systemkeychain.cpp" "$H/src/securityd/systemkeychain_compat.cpp"; do cxx_one "$f" || skc=1; done
if [ $skc = 0 ]; then
	objs=$(ls "$O"/o/*.o | grep -v "/securityd_src_\|_ucspServer\|_selfServer\|_selfUser\|_mach_notifyServer\|/src_securityd_diag\|powerwatch\|src_securityd_keybag")
	ours=""; for f in "$K/systemkeychain.cpp" "$H/src/securityd/systemkeychain_compat.cpp"; do o="$O/o/$(echo "${f#$S/}" | sed "s#^$H/##" | tr '/' '_').o"; [ -f "$o" ] && ours="$ours $o"; done
	"$LD" -arch x86_64 -platform_version macos 14.0 14.0 -undefined dynamic_lookup -dead_strip -e _main -o "$O/systemkeychain" $(echo "$objs" | grep -v "apple-security_systemkeychain\|systemkeychain_compat") $ours -L"$H/darwin-tbd" -lSystem $LIBS && echo "built $O/systemkeychain"
else echo "NOTE: systemkeychain did not compile: no System.keychain is made"; fi

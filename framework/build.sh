#!/bin/sh
# Apple's Security.framework (the client library) from Apple's open source as a Mach-O dylib, built on FreeBSD without a Mac.
#   sh framework/build.sh [OUTDIR]       SDK_WORK (default /root/oss) = where dyld/tools/sdk was run
#   SRC=dir     the Security source tree (default upstream/apple-Security)
#   SURVEY=1    compile every file that can be compiled, do not link; OUTDIR/failed.txt names what stops
#   J=n         parallel compilers (default 4)
H="$(cd "$(dirname "$0")/.." && pwd)"; O="${1:-$H/out-framework}"; W="${SDK_WORK:-/root/oss}"
mkdir -p "$O"; O="$(cd "$O" && pwd)"; I="$O/sdk/usr/include"
# our copy of the header tree with the private and Mach headers that the framework's C++ needs on top, as securityd/build.sh does (dyld checked out next to
# this repository; DYLD= another place).  Without them 479 files fail on xlocale_private.h alone.
rm -rf "$O/sdk"; cp -R "$W/sdk" "$O/sdk"; sh "${DYLD:-$H/../dyld}/tools/sdk/extend-sdk.sh" "$W" "$I" || { echo "extend-sdk failed (dyld repository: DYLD=)"; exit 1; }
S="${SRC:-$H/upstream/apple-Security}"; X="$S/OSX"; F="$H/framework"
LLVM=$(ls -d /usr/local/llvm2* 2>/dev/null | tail -1); RES=$(ls -d $LLVM/lib/clang/*/include | tail -1); LD=$LLVM/bin/ld64.lld; CC="$LLVM/bin/clang"; CXX="$LLVM/bin/clang++"
mkdir -p "$O/o" "$O/fw" "$O/mig" "$O/mach_pub/mach" "$O/mach_pub/servers"
HD="$O/hdr"; rm -rf "$HD"; mkdir -p "$HD/Security" "$HD/bsm" "$HD/kern" "$HD/security_utilities" "$HD/libDER" "$HD/servers" "$HD/System/sys" "$HD/mach-o" "$HD/IOKit"
for l in cdsa_utilities cdsa_client cdsa_plugin cdsa_utils filedb codesigning keychain cryptkit comcryption asn1 pkcs12 smime apple_csp apple_cspdl apple_file_dl apple_x509_cl apple_x509_tp authorization checkpw cms cssm manifest mds sd_cspdl ssl transform translocate; do ln -sfn "$X/libsecurity_$l/lib" "$HD/security_$l"; done
ln -sfn "$X/libsecurity_ocspd/client" "$HD/security_ocspd"; ln -sfn "$X/libsecurityd/lib" "$HD/securityd_client"
for f in "$X"/libsecurity_utilities/lib/*.h "$X"/utilities/debugging.h "$X"/utilities/simulatecrash_assert.h "$S"/header_symlinks/macOS/security_utilities/*.h; do ln -sf "$f" "$HD/security_utilities/$(basename $f)"; done
# <Security/X.h>: the public and private headers, wherever the tree keeps them (first one wins)
sechdr() { for f in "$@"; do [ -f "$f" ] && [ ! -e "$HD/Security/$(basename "$f")" ] && ln -s "$f" "$HD/Security/$(basename "$f")"; done; }
sechdr "$S"/header_symlinks/macOS/Security/*.h "$S"/header_symlinks/Security/*.h "$S"/base/*.h "$S"/cssm/*.h "$S"/trust/headers/*.h "$S"/keychain/headers/*.h "$S"/sectask/*.h
sechdr "$S"/protocol/*.h "$X"/utilities/SecXPCHelper.h "$S"/keychain/ckks/CKKS*.h "$S"/keychain/ot/OT*.h "$S"/experiment/*.h
sechdr "$X"/libsecurity_*/lib/*.h "$X"/sec/Security/*.h "$X"/utilities/SecCoreAnalytics.h "$S"/keychain/SecureObjectSync/*.h
for f in "$W"/xnu/iokit/IOKit/*.h; do ln -sf "$f" "$HD/IOKit/$(basename $f)"; done
# Apple builds the framework from two worlds: OSX/sec (the iOS code, iOS flavour of the headers, SEC_IOS_ON_OSX) and libsecurity_* (macOS headers).
# <Security/...> of the first world:
HDI="$O/hdr-sec"; rm -rf "$HDI"; mkdir -p "$HDI/Security"
for f in "$S"/header_symlinks/iOS/Security/*.h "$S"/header_symlinks/Security/*.h "$S"/base/*.h "$S"/trust/headers/*.h "$S"/keychain/headers/*.h "$X"/sec/Security/*.h "$S"/sectask/*.h "$S"/protocol/*.h "$X"/utilities/SecXPCHelper.h "$S"/keychain/ckks/CKKS*.h "$S"/keychain/ot/OT*.h; do [ -f "$f" ] && [ ! -e "$HDI/Security/${f##*/}" ] && ln -s "$f" "$HDI/Security/${f##*/}"; done
ln -sf "$S/header_symlinks/macOS/Security/SecCertificateOIDs.h" "$HDI/Security/SecCertificateOIDS.h"
ln -sf "${IOKITUSER:-/root/securityd/iokituser}/IOCFUnserialize.h" "$HD/IOKit/IOCFUnserialize.h"
cp "$W"/xnu/bsd/bsm/*.h "$I"/bsm/*.h "$H"/upstream/openbsm/bsm/*.h "$H"/securityd/compat/bsm/*.h "$HD/bsm/" 2>/dev/null
ln -sfn "$W/xnu/osfmk/device" "$HD/device"; ln -sfn "$I/corecrypto" "$HD/corecrypto"; ln -sfn "$W/Libinfo/rpc.subproj" "$HD/rpc"; ln -sfn "$S/keychain/SecureObjectSync" "$HD/Security/SecureObjectSync"
ln -sf "$W/launchd/liblaunch/bootstrap.h" "$HD/servers/bootstrap.h"; ln -sf "$H/securityd/compat/servers/bootstrap_defs.h" "$HD/servers/"; ln -sf "$W/cctools/include/mach-o/arch.h" "$HD/mach-o/arch.h"
for f in notify.h notify_keys.h; do ln -sf "$W/Libnotify/$f" "$HD/$f"; done; ln -sf "$W/xnu/bsd/sys/fileport.h" "$HD/System/sys/fileport.h"; ln -sf "$W/xnu/bsd/sys/codesign.h" "$HD/System/sys/codesign.h"; cp "$W"/xnu/osfmk/kern/cs_blobs.h "$HD/kern/"
cp /usr/local/include/sqlite3.h /usr/local/include/sqlite3ext.h /usr/include/zlib.h /usr/include/zconf.h "$W"/Libinfo/membership.subproj/*.h "$HD/"
cp "$H"/upstream/apple-libDER/libDER/*.h "$HD/libDER/"; [ -f "$HD/libDER/DERItem.h" ] || printf "#pragma once\n#include <libDER/libDER.h>\n" > "$HD/libDER/DERItem.h"
# CommonCrypto's public and private headers (apple-oss-distributions/CommonCrypto)
mkdir -p "$HD/CommonCrypto" "$HD/CommonNumerics"; for f in "$H"/upstream/apple-CommonCrypto/include/*.h "$H"/upstream/apple-CommonCrypto/include/Private/*.h; do ln -sf "$f" "$HD/CommonCrypto/$(basename $f)"; done
ln -sf "$HD/CommonCrypto/CommonNumerics.h" "$HD/CommonCrypto/CommonCRC.h" "$HD/CommonCrypto/CommonBaseXX.h" "$HD/CommonNumerics/"
# Xcode builds with header maps (a header is found by its name wherever it is): the same with one folder of links, searched last
HM="$O/hmap"; rm -rf "$HM"; mkdir -p "$HM"
find "$S" -name '*.h' | grep -v -i -E '[Tt]ests?/|regressions' | while read h; do [ -e "$HM/${h##*/}" ] || ln -s "$h" "$HM/${h##*/}"; done
# coreTLS (apple-oss-distributions/coreTLS), xar (apple-oss-distributions/xar), and the few paths the sources spell out
find "$H/upstream/apple-coreTLS" -name '*.h' | while read h; do ln -sf "$h" "$HD/${h##*/}"; done
mkdir -p "$HD/xar" "$HD/CoreServices" "$HD/Frameworks/CarbonCore.framework/Headers"
sed 's/@[A-Z_]*@/0/g' "$H/upstream/apple-xar/xar/xar.h.in" > "$HD/xar/xar.h"
ln -sf "$I/MacErrors.h" "$HD/Frameworks/CarbonCore.framework/Headers/MacErrors.h"
# the dtrace probes as empty macros (no dtrace here)
for d in "$X"/libsecurity_codesigning/lib/security_codesigning.d "$X"/libsecurity_utilities/lib/security_utilities.d; do
	n=$(basename "$d" .d); n=${n#security_}; P=$(sed -n "s/^[[:space:]]*provider[[:space:]]*\([A-Za-z0-9_]*\).*/\1/p" "$d" | head -1 | tr a-z A-Z)
	sed -n "s/^[[:space:]]*probe[[:space:]]*\([A-Za-z0-9_]*\).*/\1/p" "$d" | tr a-z A-Z | while read p; do p=$(echo "$p" | sed 's/__/_/g'); echo "#define ${P}_$p(...)"; echo "#define ${P}_${p}_ENABLED() 0"; done > "$HD/${n}_dtrace.h"
done
# <security_ocspd/...>: the client's and the common headers and the MIG output, in one folder as Xcode's header copies make it
rm -rf "$HD/security_ocspd"; mkdir -p "$HD/security_ocspd" "$O/derived_src"
for f in "$X"/libsecurity_ocspd/client/*.h "$X"/libsecurity_ocspd/common/*.h; do ln -sf "$f" "$HD/security_ocspd/${f##*/}"; done
for n in ocspd ocspdServer; do ln -sf "$O/mig/$n.h" "$HD/security_ocspd/$n.h"; done
mkdir -p "$HD/KeychainCircle" "$HD/OctagonTrust"; for f in "$S"/KeychainCircle/*.h "$S"/keychain/analytics/*.h; do ln -sf "$f" "$HD/KeychainCircle/${f##*/}"; done
for f in "$S"/keychain/OctagonTrust/*.h "$S"/keychain/ot/proto/generated_source/*.h; do ln -sf "$f" "$HD/OctagonTrust/${f##*/}"; done
ln -sf "$S/libsecurity_smime/lib/SecAsn1Item.h" "$HD/SecAsn1Item.h"
# CSSM's transition and table files, by Apple's generator (cssm-generator.sh)
perl "$X/libsecurity_cssm/lib/generator.pl" "$X/libsecurity_cssm/lib/" "$X/libsecurity_cssm/lib/generator.cfg" "$O/derived_src" >"$O/derived_src/generator.log" 2>&1 || echo "cssm generator failed"
# IOKit's power, power source and storage headers (IOKitUser from the IOKit repository, xnu's IOStorageFamily), the Mach notification server
IU="${IOKITUSER:-/root/securityd/iokituser}"; mkdir -p "$HD/IOKit/pwr_mgt" "$HD/IOKit/ps" "$HD/IOKit/storage"
for f in "$IU"/pwr_mgt.subproj/*.h; do ln -sf "$f" "$HD/IOKit/pwr_mgt/${f##*/}"; done; for f in "$IU"/ps.subproj/*.h; do ln -sf "$f" "$HD/IOKit/ps/${f##*/}"; done
[ -f "$IU/IOKitLib.h" ] && ln -sf "$IU/IOKitLib.h" "$HD/IOKit/IOKitLib.h"; ln -sf "$W"/IOStorageFamily/*.h "$HD/IOKit/storage/"
MP="$O/mach_pub/mach"
for n in mach_port mach_vm task thread_act vm_map; do
	cc -E -x c -undef -D__MIGCOM__ -D__x86_64__ -D__LP64__ -DKERNEL_USER=1 -DLIBSYSCALL_INTERFACE=1 -DMACH_KERNEL_PRIVATE=0 -nostdinc -I"$I" -I"$W/xnu/osfmk" "$W/xnu/osfmk/mach/$n.defs" 2>/dev/null | (cd "$O/mig" && "$W/build/mig/migcom" -header "$MP/$n.h" -user /dev/null -server /dev/null -sheader /dev/null >/dev/null 2>&1) || echo "mig failed: $n"
done
cp "$H/securityd/compat/servers/bootstrap_defs.h" "$HD/servers/" 2>/dev/null; ln -sf "$W/xnu/libsyscall/mach/servers/netname_defs.h" "$O/mach_pub/servers/"
cc -E -x c -undef -D__MIGCOM__ -D__x86_64__ -D__LP64__ --target=x86_64-apple-macosx14.0 -nostdinc -I"$I" -I"$W/xnu/osfmk" "$W/xnu/libsyscall/mach/servers/netname.defs" 2>/dev/null | (cd "$O/mig" && "$W/build/mig/migcom" -novouchers -header "$O/mach_pub/servers/netname.h" -user /dev/null -server /dev/null -sheader /dev/null >/dev/null 2>&1)
cc -E -x c -undef -D__MIGCOM__ -D__x86_64__ -D__LP64__ --target=x86_64-apple-macosx14.0 -nostdinc -I"$I" -I"$W/xnu/osfmk" -I"$X/libsecurity_utilities/lib" "$X/libsecurity_utilities/lib/mach_notify.defs" 2>/dev/null | (cd "$O/mig" && "$W/build/mig/migcom" -novouchers -header mach_notify.h -user /dev/null -server mach_notifyServer.c -sheader mach_notifyServer.h >/dev/null 2>&1) || echo "mig failed: mach_notify"
# MIG client stubs: securityd (ucsp) and ocspd, as Xcode's build rules make them
gen_mig() {
	n=$(basename "$1" .defs)
	cc -E -x c -undef -D__MIGCOM__ -D__x86_64__ -D__LP64__ -DKERNEL_USER=0 --target=x86_64-apple-macosx14.0 -nostdinc -I"$(dirname "$1")" -I"$X/libsecurityd/mig" -I"$I" -I"$W/xnu/osfmk" -I"$HD" -I"$O/mach_pub" "$1" 2>/dev/null | (cd "$O/mig" && "$W/build/mig/migcom" -novouchers -header $n.h -user ${n}User.cpp -server ${n}Server.cpp -sheader ${n}Server.h >/dev/null 2>"$O/mig/$n.err") || echo "mig failed: $n"
}
for d in "$X"/libsecurityd/mig/ucsp.defs "$X"/libsecurityd/mig/ucsp_old.defs $(ls "$X"/libsecurity_ocspd/mig/*.defs); do gen_mig "$d"; done

T="--target=x86_64-apple-macosx14.0 -D__DARWIN_UNIX03=1 -D__DARWIN_64_BIT_INO_T=1 -D__DARWIN_VERS_1050=1 -D__DARWIN_ONLY_UNIX_CONFORMANCE=1 -D__DARWIN_ONLY_64_BIT_INO_T=1 -D__DARWIN_ONLY_VERS_1050=1 -DXNU_PLATFORM_MacOSX -fblocks -O1 -g0 -Wno-everything -fvisibility=default"
DEFS="-Werror=implicit-function-declaration -DCK_SECURITY_BUILD=1 -DCRYPTKIT_CSP_ENABLE=1 -DNDEBUG=1 -DDYLD_DRIVERKIT_UNAVAILABLE= -DDYLD_EXCLAVEKIT_UNAVAILABLE= $EXTRA_DEFS"
INC="-I$O -I$O/mach_pub -I$F/compat -I$H/securityd/compat -I$HD -I$H/compat -I$S/header_symlinks/macOS -I$S/header_symlinks -I$S -I$X -I$X/sec -I$X/utilities -I$X/sec/Security -I$X/sec/ipc -I$S/base -I$S/trust -I$S/trust/headers -I$S/keychain/headers -I$S/sectask -I$X/libsecurity_asn1 -I$X/libsecurity_utilities/lib -I$X/libsecurity_cdsa_utilities/lib -I$X/libsecurity_cssm/lib -I$X/libsecurityd/lib -I$X/libsecurity_codesigning/lib -I$X/libsecurity_keychain/lib -I$X/libsecurity_transform/lib -I$S/keychain/securityd -I$S/OSX/sec/SharedWebCredential -I$O/mig -I$W/launchd/liblaunch -I$X/libsecurity_apple_csp/open_ssl -I$X/libsecurity_codesigning/antlr2 -I$HM -isystem $W/sdk/stubs"
C_INC="-nostdinc -isystem $RES -isystem $I"
CXX_INC="-nostdinc -nostdinc++ -isystem $W/llvm-libcxx/libcxx/include -isystem $W/libcxx-cfg -isystem $W/llvm-libcxx/libcxxabi/include -isystem $RES -isystem $I"
# the open Foundation headers of dyld/tools/sdk, patched as build.sh does
if [ ! -d "$O/ravyn" ]; then
	cp -R "$W/sdk/ravyn" "$O/ravyn"
	grep -rl "typedef float CGFloat;" "$O/ravyn" | while read f; do sed -i.bak "s/typedef float CGFloat;/typedef double CGFloat;/" "$f"; rm -f "$f.bak"; done
	sed -i.bak "s/typedef enum NSComparisonResult {/typedef enum NSComparisonResult : long {/" "$O/ravyn/Foundation/NSObject.h"; rm -f "$O/ravyn/Foundation/NSObject.h.bak"
fi
OBJC="-fobjc-runtime=macosx-14.0 -isystem $O/ravyn"
CPRE="-include $H/compat/prelude.h -include $H/compat/security_undeclared.h -include $F/compat/prelude_fw.h"
CXXPRE="-include $H/securityd/compat/prelude++.h -include $W/xnu/osfmk/mach/notify.h -include $F/compat/prelude_fw.h"
{
	echo "CC='$CC'; CXX='$CXX'; T='$T'; DEFS='$DEFS'"
	echo "INC='$INC'"; echo "C_INC='$C_INC'"; echo "CXX_INC='$CXX_INC'"; echo "OBJC='$OBJC'; CPRE='$CPRE'; CXXPRE='$CXXPRE'"
	echo "O='$O'; S='$S'; H='$H'; HDI='$HDI'"
} > "$O/env.sh"
# today's libDER reads the content of subjectPublicKeyInfo, not its whole DER (SecCertificateParse calls DERParseSequenceContent on it); the published
# libDER (57740) still saves the DER.  A generated copy of the one table, upstream stays unmodified.
mkdir -p "$O/gen"; sed '/DER_OFFSET(DERTBSCert, subjectPubKey)/,/}/ s/DER_DEC_NO_OPTS | DER_DEC_SAVE_DER | DER_ENC_WRITE_DER/DER_DEC_NO_OPTS/' "$H/upstream/apple-libDER/libDER/DER_CertCrl.c" > "$O/gen/DER_CertCrl.c"
! cmp -s "$H/upstream/apple-libDER/libDER/DER_CertCrl.c" "$O/gen/DER_CertCrl.c" || { echo "libDER patch did not apply"; exit 1; }
# the CDSA database schemas, from m4 as Apple's project generates them
# p12import's PBES2 template: only in libsecurity_asn1's pkcs12Templates.c, whose other names libsecurity_pkcs12 already has
{ sed -n '/^#include/p' "$X/libsecurity_asn1/lib/pkcs12Templates.c"
  sed -n '/^const SecAsn1Template NSS_P12_PBEPRF_ParamsTemplate/,/NSS_P12_PBE2_ParamsTemplate\[\]/p' "$X/libsecurity_asn1/lib/pkcs12Templates.c" | sed '/NSS_P12_PBE2_ParamsTemplate\[\]/d; s/^const SecAsn1Template/static const SecAsn1Template/'
  sed -n '/^const SecAsn1Template NSS_P12_PBE2_ParamsTemplate\[\]/,/{0}};/p' "$X/libsecurity_asn1/lib/pkcs12Templates.c"; } > "$O/gen/p12pbe2.c"
for n in KeySchema Schema; do m4 "$X/libsecurity_cdsa_utilities/lib/$n.m4" > "$O/gen/$n.cpp" || { echo "m4 $n failed"; exit 1; }; done
sh "$F/sources.sh" "$S" "$O" > "$O/sources.txt"
export PEAR_ENV="$O/env.sh"
< "$O/sources.txt" xargs -n 1 -P "${J:-4}" sh "$F/cc.sh" > "$O/build.log" 2>&1
grep '^FAILED' "$O/build.log" > "$O/failed.txt"
echo "sources: $(wc -l < "$O/sources.txt" | tr -d ' '), failed: $(wc -l < "$O/failed.txt" | tr -d ' ')"
[ -z "$SURVEY" ] || exit 0
[ -s "$O/failed.txt" ] && { cat "$O/failed.txt"; exit 1; }
sh "$F/link.sh" "$O" "$LD"

#!/bin/sh
# one source of the framework -> one object (called by framework/build.sh, flags in $PEAR_ENV)
. "$PEAR_ENV"
f="$1"; n=$(echo "${f#$S/}" | sed "s#^$H/##; s#^$O/##" | tr / _); o="$O/o/$n.o"
[ -f "$o" ] && [ "$o" -nt "$f" ] && exit 0
per=""; F="$H/framework"
case "$f" in "$S"/sectask/SecTask.c) ;; "$S"/OSX/sec/*|"$S"/sectask/*) INC="-I$HDI $INC"; per="-DSEC_IOS_ON_OSX=1 -DSECITEM_SHIM_OSX=1 -Dpbkdf2=sec_pbkdf2 -I$S/header_symlinks/iOS -include $F/compat/oids_pear.h";; esac
case "$f" in "$S"/OSX/utilities/fileIo.c) per="$per -DwriteFile=utilities_writeFile -DwriteFileSizet=utilities_writeFileSizet -DreadFile=utilities_readFile -DreadFileSizet=utilities_readFileSizet";; esac
case "$f" in
"$S"/OSX/libsecurity_apple_csp/*) INC="-I$S/OSX/libsecurity_apple_csp/lib $INC";;
"$S"/protocol/*) INC="-I$HDI $INC";;
*/SOSCircle.c) per="$per -DkSecKeySignatureSize=1";;	# SecKeyPriv.h kSecKeySignatureSize (the iOS key operation sizes)
*/SecImportExport.c) per="$per -include AssertMacros.h";;
*/SecIdentity.cpp) per="$per -include $F/compat/der_from_object.h";;
*/DLDBListCFPref.cpp) per="$per -std=gnu++20";;
*/LegacyAPICounts.m) per="$per -include Security/SecTask.h";;
*/AtomicFile.cpp) per="$per -include $F/compat/mkrtemp_pear.h";;
*/SecCode.cpp|*/trampolineClient.cpp) per="$per -include xpc/connection.h";;
*/SecSignVerifyTransform.c) per="$per -include $F/compat/dyld_versions.h";;
*/SOSCloudCircle.m) per="$per -include $F/compat/bool_true.h";;
*/SecKeyProxy.m|*/SecKEMKey.m|*/SecMLDSAKey.m|*/SecKyberKey.m) per="$per -include Security/SecItem.h -include Security/SecAccessControl.h";;
*/bundlediskrep.cpp) per="$per -include $F/compat/cfbundle_unique.h";;
*/csutilities.cpp|*/signerutils.cpp) per="$per -include $F/compat/copyfile_state.h -include asl.h";;
*/SecAssessment.cpp) per="$per -include $F/compat/syspolicy_probes.h -include $F/compat/cfbundle_unique.h";;
*/policydb.cpp|*/policyengine.cpp|*/xpcengine.cpp) per="$per -include $F/compat/syspolicy_probes.h";;
*/SecRecoveryPassword.c) per="$per -DASL_KEY_FACILITY=\"Facility\"";;
esac
case "$f" in */SOSInternal.m|*/SecProtocolConfiguration.m|*/OTClique.m|*/SecRecoveryKey.m) per="$per -include $F/compat/prelude_fw_sos.h";; */reqinterp.cpp) per="$per -include $F/compat/oids_pear.h -include IOKit/IOCFUnserialize.h";; esac
case "$f" in */libsecurity_smime/*) per="$per -include sys/param.h";; */src/absent.cpp) INC="-I$X/libsecurity_codesigning/lib $INC";; */policyengine.cpp) per="$per -include $F/compat/ls_risk.h";; */piddiskrep.cpp|*/cskernel.cpp) per="$per -include $F/compat/libproc_pear.h";; */SecCode.cpp) per="$per -include $F/compat/xpc_pear.h";; esac
case "$f" in */dsa_gen.c|*/SecAsn1TimeUtils.c|*/sslTransport.c|*/sec/ipc/client.c|*/SecProtocolTypes.m|*/SecTask.c|*/SecRSAKey.c) per="$per -include $F/compat/decls_pear.h";; */SecEMCS.m|*/SecKeyProxy.m) per="$per -include Security/SecRandom.h -include Security/SecCertificate.h";; */SOSCircle.c) per="$per -include $F/compat/decls_pear.h -DPEAR_DECL_SECKEY";; */SecTrust.c) per="$per -include $F/compat/decls_pear.h";; esac
case "$f" in */SecKnownFilePaths.m) per="$per -include $F/compat/homeurl_pear.h";; esac
case "$f" in */libsecurity_checkpw/*) INC="-I$H/compat/pam -I$H/upstream/apple-OpenPAM/include $INC";; esac
case "$f" in *.m|*.mm) case "$f" in "$S"/OSX/sec/*|"$S"/OSX/utilities/*|"$S"/protocol/*|"$S"/keychain/*|"$S"/experiment/*|"$S"/Analytics/*|"$S"/OSX/sec/ipc/*|"$S"/OSX/libsecurity_codesigning/*) per="$per -include $H/compat/foundation_additions.h -include $F/compat/prelude_fw_objc.h";; esac;; esac
case "$f" in
*.c)   set -- $CC $T $C_INC $DEFS $CPRE -std=gnu11 $INC $per ;;
*.m)   set -- $CC $T $C_INC $DEFS $CPRE $OBJC -std=gnu11 -fobjc-arc $INC $per ;;
*.cpp|*.cp) case "$f" in */seccfobject.cpp|*/StaticCode.cpp) per="$per -x objective-c++ $OBJC";; esac; set -- $CXX $T $CXX_INC $DEFS $CXXPRE -std=gnu++17 $INC $per ;;
*.mm)  set -- $CXX $T $CXX_INC $DEFS $CXXPRE $OBJC -std=gnu++17 -fobjc-arc $INC $per ;;
esac
# ARC casts without __bridge that our clang refuses: a generated copy of the one file, upstream stays unmodified
in="$f"; case "$f" in */SecKeyProxy.m) in="$O/gen/SecKeyProxy.m"; mkdir -p "$O/gen"; LC_ALL=C sed 's/(SecCertificateRef)certificate\([^A-Za-z]\)/(__bridge SecCertificateRef)certificate\1/g; s/(CFDataRef)certificateData/(__bridge CFDataRef)certificateData/g' "$f" > "$in";; esac
"$@" -c "$in" -o "$o" 2>"$o.log" || { echo "FAILED ${f#$S/}: $(grep -m2 -E 'error:' "$o.log" | sed "s#$O/##g; s#$S/##g" | tr '\n' ' ' | cut -c1-260)"; rm -f "$o"; exit 0; }
rm -f "$o.log"

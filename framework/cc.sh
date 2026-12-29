#!/bin/sh
# one source of the framework -> one object (called by framework/build.sh, flags in $PEAR_ENV)
. "$PEAR_ENV"
f="$1"; n=$(echo "${f#$S/}" | sed "s#^$H/##; s#^$O/##" | tr / _); o="$O/o/$n.o"
[ -f "$o" ] && [ "$o" -nt "$f" ] && exit 0
per=""; F="$H/framework"
case "$f" in "$S"/OSX/sec/*|"$S"/sectask/*) INC="-I$HDI $INC"; per="-DSEC_IOS_ON_OSX=1 -DSECITEM_SHIM_OSX=1 -Dpbkdf2=sec_pbkdf2 -I$S/header_symlinks/iOS -include $F/compat/oids_pear.h";; esac
case "$f" in "$S"/OSX/utilities/fileIo.c) per="$per -DwriteFile=utilities_writeFile -DwriteFileSizet=utilities_writeFileSizet -DreadFile=utilities_readFile -DreadFileSizet=utilities_readFileSizet";; esac
case "$f" in
"$S"/OSX/libsecurity_apple_csp/*) INC="-I$S/OSX/libsecurity_apple_csp/lib $INC";;
"$S"/protocol/*) INC="-I$HDI $INC";;
*/SecImportExport.c) per="$per -include AssertMacros.h";;
*/SecIdentity.cpp) per="$per -include $F/compat/der_from_object.h";;
*/DLDBListCFPref.cpp) per="$per -std=gnu++20";;
*/LegacyAPICounts.m) per="$per -include Security/SecTask.h";;
*/AtomicFile.cpp) per="$per -include $F/compat/mkrtemp_pear.h";;
*/SecCode.cpp|*/trampolineClient.cpp) per="$per -include xpc/connection.h";;
*/SecSignVerifyTransform.c) per="$per -include $F/compat/dyld_versions.h";;
*/SecAssessment.cpp|*/policydb.cpp|*/policyengine.cpp|*/xpcengine.cpp) per="$per -include $F/compat/syspolicy_probes.h";;
*/SecRecoveryPassword.c) per="$per -DASL_KEY_FACILITY=\"Facility\"";;
esac
case "$f" in *.m|*.mm) case "$f" in "$S"/OSX/sec/*|"$S"/OSX/utilities/*|"$S"/protocol/*|"$S"/keychain/*|"$S"/experiment/*|"$S"/OSX/libsecurity_codesigning/*) per="$per -include $H/compat/foundation_additions.h -include $F/compat/prelude_fw_objc.h";; esac;; esac
case "$f" in
*.c)   set -- $CC $T $C_INC $DEFS $CPRE -std=gnu11 $INC $per ;;
*.m)   set -- $CC $T $C_INC $DEFS $CPRE $OBJC -std=gnu11 -fobjc-arc $INC $per ;;
*.cpp) case "$f" in */seccfobject.cpp) per="$per -x objective-c++ $OBJC";; esac; set -- $CXX $T $CXX_INC $DEFS $CXXPRE -std=gnu++17 $INC $per ;;
*.mm)  set -- $CXX $T $CXX_INC $DEFS $CXXPRE $OBJC -std=gnu++17 -fobjc-arc $INC $per ;;
esac
"$@" -c "$f" -o "$o" 2>"$o.log" || { echo "FAILED ${f#$S/}: $(grep -m2 -E 'error:' "$o.log" | sed "s#$O/##g; s#$S/##g" | tr '\n' ' ' | cut -c1-260)"; rm -f "$o"; exit 0; }
rm -f "$o.log"

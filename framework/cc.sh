#!/bin/sh
# one source of the framework -> one object (called by framework/build.sh, flags in $PEAR_ENV)
. "$PEAR_ENV"
f="$1"; n=$(echo "${f#$S/}" | sed "s#^$H/##; s#^$O/##" | tr / _); o="$O/o/$n.o"
[ -f "$o" ] && [ "$o" -nt "$f" ] && exit 0
per=""
case "$f" in "$S"/OSX/sec/*|"$S"/sectask/*) INC="-I$HDI $INC"; per="-DSEC_IOS_ON_OSX=1 -I$S/header_symlinks/iOS";; esac
[ -f "$H/framework/perfile.sh" ] && . "$H/framework/perfile.sh"
case "$f" in
*.c)   set -- $CC $T $C_INC $DEFS $CPRE -std=gnu11 $INC $per ;;
*.m)   set -- $CC $T $C_INC $DEFS $CPRE $OBJC -std=gnu11 -fobjc-arc $INC $per ;;
*.cpp) case "$f" in */seccfobject.cpp) per="$per -x objective-c++ $OBJC";; esac; set -- $CXX $T $CXX_INC $DEFS $CXXPRE -std=gnu++17 $INC $per ;;
*.mm)  set -- $CXX $T $CXX_INC $DEFS $CXXPRE $OBJC -std=gnu++17 -fobjc-arc $INC $per ;;
esac
"$@" -c "$f" -o "$o" 2>"$o.log" || { echo "FAILED ${f#$S/}: $(grep -m2 -E 'error:' "$o.log" | sed "s#$O/##g; s#$S/##g" | tr '\n' ' ' | cut -c1-260)"; rm -f "$o"; exit 0; }
rm -f "$o.log"

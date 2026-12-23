#!/bin/sh
# sh framework/test/run.sh OUTDIR ARGS...      (TEST=name picks framework/test/<name>.c, default sfcert; PREPARE=1 only builds the two programs)   (after framework/build.sh; on a pearOS system with darwinator and the Mac's cache)
# The test program linked twice: against the Mac's Security.framework, and against ours under another install name (not yet in place of the Mac's:
# that needs every name the other libraries of the cache bind).  The two outputs are compared.
set -e
F="$(cd "$(dirname "$0")/.." && pwd)"; O="$1"; shift; . "$O/env.sh"; T="$O/test"; mkdir -p "$T"; N="${TEST:-sfcert}"
LD=$(ls /usr/local/llvm*/bin/ld64.lld | tail -1)
# only what the test program reaches (dead stripped): dyld binds every import at load, and the parts that do not build yet would stop it
$CC $T_FLAGS -w --target=x86_64-apple-macosx14.0 -D__DARWIN_ONLY_UNIX_CONFORMANCE=1 $C_INC $CPRE $INC -c "$F/test/$N.c" -o "$T/$N.o"
$(dirname "$(ls /usr/local/llvm*/bin/ld64.lld | tail -1)")/llvm-nm -u --format=just-symbols "$T/$N.o" | grep -E '^_(k?Sec|k?SSL|k?Authorization|k?CMS|sec_)' > "$T/exports.txt"
# OBJS_RE: restrict the link to the objects whose name matches (a part of the framework, when the rest does not build yet)
[ -z "$OBJS_RE" ] || export OBJS="$(ls "$O"/o/*.o | grep -E "$OBJS_RE" | tr '\n' ' ')"
EXPORTS="$T/exports.txt" LDEXTRA=-dead_strip NAME=@executable_path/PearSecurity sh "$F/link.sh" "$O" "$LD" >/dev/null
mv "$O/Security" "$T/PearSecurity"
L="-arch x86_64 -platform_version macos 14.0 14.0 -undefined dynamic_lookup -L$H/darwin-tbd"
"$LD" $L -o "$T/$N-mac" "$T/$N.o" -lSystem "$O/fw/CoreFoundation.tbd" "$O/fw/Security-mac.tbd"
"$LD" $L -o "$T/$N-ours" "$T/$N.o" -lSystem "$T/PearSecurity" "$O/fw/CoreFoundation.tbd"
[ -z "$PREPARE" ] || exit 0
"$T/$N-mac" "$@" > "$T/mac.txt" || echo "mac: exit $?"
"$T/$N-ours" "$@" > "$T/ours.txt" || echo "ours: exit $?"
diff "$T/mac.txt" "$T/ours.txt" && echo "identical: $(wc -l < "$T/mac.txt" | tr -d ' ') lines"

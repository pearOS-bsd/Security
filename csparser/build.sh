#!/bin/sh
# csparser.bundle, the parser of code requirements that Security.framework loads from its PlugIns folder, built from Apple's open source (upstream/apple-Security,
# APSL 2.0) as an x86_64 Mach-O bundle on FreeBSD: OSX/lib/plugins/csparser.cpp, libsecurity_codesigning (antlrplugin, the parser and lexer that ANTLR 2.7.7 made
# from requirements.grammar, Requirement::Maker) and the ANTLR 2 C++ runtime (public domain).  Like Apple's it exports one symbol, findAntlrPlugin, and links the
# rest statically.  No Java here: the generated parser is in upstream/ as Apple ships it (tests/csparser-grammar.sh checks it against the grammar).
#   sh csparser/build.sh [OUTDIR]   -> OUTDIR/csparser.bundle      SDK_WORK (default /root/oss) = where dyld/tools/sdk was run; DYLD= the dyld repository
set -e
H="$(cd "$(dirname "$0")/.." && pwd)"; O="${1:-$H/out}"; mkdir -p "$O"; O="$(cd "$O" && pwd)"; W="$O/csparser-obj"; rm -rf "$W"
S="$H/upstream/apple-Security"; X="$S/OSX"; CS="$X/libsecurity_codesigning"
# ours, the two entry objects: what the linker must keep (everything else is pulled from the static library)
MAIN="$X/lib/plugins/csparser.cpp $CS/lib/antlrplugin.cpp"
LIB="$CS/lib/RequirementLexer.cpp $CS/lib/RequirementParser.cpp $CS/lib/requirement.cpp $CS/lib/reqmaker.cpp $CS/lib/cserror.cpp $CS/lib/csutilities.cpp"
LIB="$LIB $(ls "$CS"/antlr2/src/*.cpp | grep -v '/dll\.cpp') $(ls "$X"/libsecurity_utilities/lib/*.cpp "$X"/libsecurity_cdsa_utilities/lib/*.cpp | grep -v 'muscle++\|powerwatch\|unix++') $(ls "$X"/utilities/*.c | grep -v SecAKSWrappers) $H/src/trustd/log.c"
# the dtrace probes of security_codesigning.d as empty macros (no dtrace here): CODESIGN_<PROBE>(...) and CODESIGN_<PROBE>_ENABLED()
G="$O/csparser-inc"; mkdir -p "$G"
sed -n "s/^[[:space:]]*probe[[:space:]]*\([A-Za-z0-9_]*\)(.*/\1/p" "$CS/lib/security_codesigning.d" | while read -r n; do u=$(echo "$n" | sed 's/__/_/g' | tr a-z A-Z); echo "#define CODESIGN_$u(...)"; echo "#define CODESIGN_${u}_ENABLED() 0"; done > "$G/codesigning_dtrace.h"
# the header tree and the compiler flags of the other Apple C++ sources (securityd/build.sh with SOURCES only compiles the files it is given)
EXTRA_DEFS="$EXTRA_DEFS -USECURITYD -I$CS/antlr2 -I$G -include $H/csparser/compat/csparser_compat.h" SOURCES="$MAIN $LIB" FLAGS_OUT="$O/csparser.flags" sh "$H/securityd/build.sh" "$W" >"$O/csparser-cc.log" 2>&1 || { tail -20 "$O/csparser-cc.log"; exit 1; }
grep -q '^failed: 0$' "$O/csparser-cc.log" || { grep -m20 -e FAILED -e '^failed:' "$O/csparser-cc.log"; exit 1; }
LLVM=$(ls -d /usr/local/llvm2* 2>/dev/null | tail -1)
obj() { echo "$W/o/$(echo "${1#$S/}" | sed "s#^$H/##" | tr / _).o"; }
rm -f "$W/libcsparser.a"; for f in $LIB; do "$LLVM/bin/llvm-ar" qc "$W/libcsparser.a" "$(obj "$f")"; done; "$LLVM/bin/llvm-ranlib" "$W/libcsparser.a"
stub() { printf -- "--- !tapi-tbd\ntbd-version:     4\ntargets:         [ x86_64-macos ]\ninstall-name:    '%s'\ncurrent-version: 1\nexports:\n  - targets:         [ x86_64-macos ]\n    symbols:         []\n...\n" "$2" > "$W/$1.tbd"; }
stub CoreFoundation /System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation
stub Security /System/Library/Frameworks/Security.framework/Versions/A/Security
stub libc++ /usr/lib/libc++.1.dylib
B="$O/csparser.bundle/Contents"; rm -rf "$O/csparser.bundle"; mkdir -p "$B/MacOS"
"$LLVM/bin/ld64.lld" -arch x86_64 -platform_version macos 14.0 14.0 -bundle -dead_strip -exported_symbol _findAntlrPlugin -undefined dynamic_lookup \
	-o "$B/MacOS/csparser" $(for f in $MAIN; do obj "$f"; done) "$W/libcsparser.a" -L"$H/darwin-tbd" -lSystem "$W/CoreFoundation.tbd" "$W/Security.tbd" "$W/libc++.tbd"
chmod 755 "$B/MacOS/csparser"
# dynamic_lookup would hide a file missing from LIB: none of Apple's C++ may stay undefined (unix++.cpp is left out: nothing kept uses it and it needs the IOKit headers)
if "$LLVM/bin/llvm-nm" -u "$B/MacOS/csparser" | grep '8Security'; then echo "undefined symbols of the Security sources"; exit 1; fi
cp "$H/csparser/Info.plist" "$H/csparser/version.plist" "$B/"; chmod 644 "$B/Info.plist" "$B/version.plist"
[ -n "$KEEP_OBJ" ] || rm -rf "$W" "$G"
echo "built $O/csparser.bundle"

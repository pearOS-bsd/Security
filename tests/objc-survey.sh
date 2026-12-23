#!/bin/sh
# Survey: compile each Objective-C file of Apple's trustd with the policygraph flags, print the first errors (what stops the real file from being used instead of a C port).
#   sh tests/objc-survey.sh OUTDIR file.m...      (OUTDIR of a finished build.sh run)
H="$(cd "$(dirname "$0")/.." && pwd)"; O="$1"; shift; W="${SDK_WORK:-/root/oss}"; I="$W/sdk/usr/include"; S="$H/upstream/apple-Security"
RES=$(ls -d /usr/local/llvm*/lib/clang/*/include 2>/dev/null | tail -1); CC="${CC:-clang}"
. "$H/flags.sh"
for f in "$@"; do
	b=$(basename "$f" .m)
	echo "== $b"
	$CC $T $DEFS -x objective-c -fobjc-runtime=macosx-14.0 -fobjc-arc -fblocks -O1 -Wno-everything -Werror=implicit-function-declaration -include "$H/compat/prelude.h" -include "$H/compat/security_undeclared.h" \
		${OBJC_EXTRA} -isystem "$O/ravyn" $INC -c "$S/trust/trustd/$f" -o "$O/o/survey-$b.o" 2>&1 | grep -E "error" | head -${N:-6}
done

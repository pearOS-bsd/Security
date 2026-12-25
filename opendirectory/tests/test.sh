#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Differential test on a Mac: tests/odcheck.c with Apple's OpenDirectory.framework and with ours, both against Apple's opendirectoryd.
#   sh opendirectory/tests/test.sh [OUTDIR]        (with passwordless sudo, also a user with a password, removed at the end)
set -e
H=$(cd "$(dirname "$0")/.." && pwd); O=${1:-$(mktemp -d)}; mkdir -p "$O"; O=$(cd "$O" && pwd)
MAC=1 sh "$H/build.sh" "$O/root"
clang -w -o "$O/odcheck" "$H/tests/odcheck.c" -framework OpenDirectory -framework CoreFoundation
F="$O/root/System/Library/Frameworks"; OURS="$F:$F/OpenDirectory.framework/Versions/A/Frameworks"
DYLD_FRAMEWORK_PATH=$OURS DYLD_PRINT_LIBRARIES=1 "$O/odcheck" 2>&1 | grep -q "$F/OpenDirectory.framework/Versions/A/Frameworks/CFOpenDirectory" || { echo "ours is not the framework loaded"; exit 1; }
AS=""; USERS="root"
if sudo -n true 2>/dev/null; then
	AS="sudo -n"; U=auodtest
	sudo dscl . -create /Users/$U; for kv in "UniqueID 701" "PrimaryGroupID 20" "UserShell /bin/sh" "NFSHomeDirectory /Users/$U"; do sudo dscl . -create /Users/$U $kv; done
	sudo dscl . -passwd /Users/$U au-Pw-1
	trap 'sudo dscl . -delete /Users/auodtest' EXIT
	USERS="root $U:au-Pw-1"
fi
bad=0
for u in $USERS; do
	set -- $(echo "$u" | tr : ' ')
	$AS "$O/odcheck" "$@" > "$O/apple.out" 2>&1 || echo "apple status $?"
	$AS env DYLD_FRAMEWORK_PATH="$OURS" "$O/odcheck" "$@" > "$O/ours.out" 2>&1 || echo "ours status $?"
	echo "== $1: $(wc -l < "$O/apple.out") lines"
	diff "$O/apple.out" "$O/ours.out" && echo IDENTICAL || bad=1
done
exit $bad

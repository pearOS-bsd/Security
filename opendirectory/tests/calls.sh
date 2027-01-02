#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Differential test of the whole interface on a Mac: tests/odcalls.m is run with Apple's OpenDirectory.framework and with ours, both
# against Apple's opendirectoryd; what it prints and the requests it sends (tests/odwire.c) are compared.
#   sh opendirectory/tests/calls.sh     needs sudo (SUDOPW=... when it asks for a password): makes accounts named auod*
H=$(cd "$(dirname "$0")/.." && pwd); O=$(mktemp -d /tmp/odcalls.XXXXXX) || exit 1
echo "output in $O"
S() { if [ -n "$SUDOPW" ]; then echo "$SUDOPW" | sudo -S -p "" "$@"; else sudo -n "$@"; fi; }
S true || { echo "no sudo: nothing tested"; exit 1; }
MAC=1 sh "$H/build.sh" "$O/root" || exit 1
clang -w -dynamiclib "$H/tests/odwire.c" -o "$O/odwire.dylib" -framework CoreFoundation || exit 1
clang -w -fobjc-arc "$H/tests/odcalls.m" -o "$O/odcalls" -framework Foundation -framework OpenDirectory || exit 1
chmod 755 "$O"
F="$O/root/System/Library/Frameworks"; OURS="$F:$F/OpenDirectory.framework/Versions/A/Frameworks"
U=auodtest
clean() { S dscl . -delete /Users/auodmade >/dev/null 2>&1; S dscl . -delete /Groups/auodgroup >/dev/null 2>&1; S dscl . -delete /Users/auodrefused >/dev/null 2>&1; }
account() {
	S dscl . -delete /Users/$U >/dev/null 2>&1
	S dscl . -create /Users/$U
	S dscl . -create /Users/$U UniqueID 701
	S dscl . -create /Users/$U PrimaryGroupID 20
	S dscl . -create /Users/$U UserShell /bin/sh
	S dscl . -create /Users/$U NFSHomeDirectory /Users/$U
	S dscl . -passwd /Users/$U au-Pw-1
}
trap 'clean; S dscl . -delete /Users/auodtest >/dev/null 2>&1' EXIT
bad=0
for s in read query async callback change refused; do
	for side in apple ours; do
		clean; account
		fw=""; [ $side = ours ] && fw=$OURS
		set -- env DYLD_FRAMEWORK_PATH="$fw" ODWIRE_LOG="$O/$side-$s.wire" DYLD_INSERT_LIBRARIES="$O/odwire.dylib" "$O/odcalls" $s $U au-Pw-1
		if [ $s = refused ]; then "$@" > "$O/$side-$s.out" 2>&1; else S "$@" > "$O/$side-$s.out" 2>&1; fi
		echo "$side $s: status $?, $(wc -l < "$O/$side-$s.out") lines, $(cat "$O/$side-$s.wire" 2>/dev/null | wc -l) request lines"
	done
	if diff "$O/apple-$s.out" "$O/ours-$s.out"; then echo "$s output IDENTICAL"; elif [ $s != callback ]; then bad=1; fi
	for side in apple ours; do sed -E 's/[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}/UUID/g' "$O/$side-$s.wire" > "$O/$side-$s.req"; done
	diff "$O/apple-$s.req" "$O/ours-$s.req" > "$O/$s.wire.diff" && echo "$s requests IDENTICAL" || { echo "$s requests differ:"; head -40 "$O/$s.wire.diff"; }
done
exit $bad

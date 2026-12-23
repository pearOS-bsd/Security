#!/bin/sh
# secd end to end on the pearOS VM, as root (darwinator loaded, kern.darwinator.entitlements=1, the Mac's dyld cache in place).  Every case starts a fresh secd under the
# private launchd (secd-run.sh); the database (~/Library/Keychains/<host uuid>/keychain-2.db) and the key store (AKS_DIR) stay between cases.  The expected files are
# what macOS 26.7.2 answers to the same program (run on the Mac VM).
#   sh tests/secd-e2e.sh LAUNCHD OUTDIR WORKDIR KCYCLE_SIGNED [KCYCLE_UNSIGNED]
# KCYCLE_SIGNED: out/tests/kcycle signed ad hoc with tests/kcycle.entitlements on a Mac (codesign --force -s - --entitlements ...); the VM has no signing tool.
set -e
H="$(cd "$(dirname "$0")" && pwd)"; L="$1"; O="$2"; T="$3"; KS="$4"; US="${5:-}"; fail=0
rm -rf "$T" "$HOME/Library/Keychains"; mkdir -p "$T"
case_() {	# name expected-file "program args" [allowed: diff lines are only expected for "known" cases]
	out="$T/$1.out"
	LINES_OUT=60 sh "$H/secd-run.sh" "$L" "$O" "$T" "$3" 2>&1 | sed -n '/^--- secd.log/q;p' | grep -E '^(add|copy|update|delete)' > "$out" || true
	if diff -u "$H/$2" "$out" > "$T/$1.diff"; then echo "PASS $1"; else echo "FAIL $1"; cat "$T/$1.diff"; fail=1; fi
}
# the first start creates the key bag and the database (slow on the VM, longer than the 15 s the client waits): one warm-up run, output not checked
sh "$H/secd-run.sh" "$L" "$O" "$T" "$KS -d" >/dev/null 2>&1 || true
case_ entitled      kcycle-entitled.expected     "$KS"
[ -n "$US" ] && case_ unsigned kcycle-unsigned.expected "$US"
case_ other-group   kcycle-othergroup.expected   "$KS -g other.group"
case_ own-group     kcycle-entitled.expected     "$KS -g pearos.kcycle"
# persistence: add in one secd, read in the next, nothing readable in the database file, delete, gone
out="$T/persist.out"; : > "$out"
for a in "-a" "-a" "-c"; do LINES_OUT=60 sh "$H/secd-run.sh" "$L" "$O" "$T" "$KS $a" 2>&1 | sed -n '/^--- secd.log/q;p' | grep -E '^(add|copy|delete)' >> "$out" || true; done
if grep -a -r -q "persistent-secret" "$HOME/Library/Keychains"; then echo "FAIL the secret is readable in the keychain database"; fail=1; else echo "PASS secret not readable in keychain-2.db(-wal)"; fi
for a in "-d" "-d" "-c"; do LINES_OUT=60 sh "$H/secd-run.sh" "$L" "$O" "$T" "$KS $a" 2>&1 | sed -n '/^--- secd.log/q;p' | grep -E '^(add|copy|delete)' >> "$out" || true; done
if diff -u "$H/kcycle-persist.expected" "$out" > "$T/persist.diff"; then echo "PASS persist"; else echo "FAIL persist"; cat "$T/persist.diff"; fail=1; fi
exit $fail

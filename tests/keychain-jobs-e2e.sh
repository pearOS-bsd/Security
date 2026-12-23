#!/bin/sh
# secd, securityd and trustd started by launchd (tests/jobs-run.sh: the installed job plists in a launchd of d), end to end on the pearOS VM, as root.  The clients are Apple's
# Security.framework (from the Mac's cache) in plain Mac programs run as USER; their output is compared with what macOS 26.7.2 prints for the same program (the *.expected files).
#   sh tests/keychain-jobs-e2e.sh LAUNCHD ROOT USER WORKDIR BINDIR     BINDIR (reachable by USER): kcycle-e (kcycle signed on a Mac with tests/kcycle.entitlements: the VM has no signing tool),
#   kmatrix-e (tests/kmatrix.c signed the same way, optional), kcycle (unsigned), kclegacy, trusteval; optional BINDIR/certs/<leaf.der int.der> of www.apple.com for the trust case.
# SECD_ONLY=1: only the secd cases (no change to /private/var/db/mds, no securityd / trustd job).
# kern.darwinator.entitlements is 1 during the secd cases (darwinator then answers csops entitlements from the signature) and set back to its old value at the end.
H="$(cd "$(dirname "$0")" && pwd)"; L="$1"; R="$2"; U="$3"; T="$4"; B="$5"; fail=0
old=$(sysctl -n kern.darwinator.entitlements); trap 'sysctl kern.darwinator.entitlements=$old >/dev/null' EXIT
kldstat -q -m darwinator || { echo "darwinator not loaded"; exit 1; }
[ -n "$(sysctl -n security.mac.sandbox.sentinel 2>/dev/null)" ] || echo "NOTE: no security.mac.sandbox.sentinel: securityd cannot name a temporary file (SecKeychainCreate fails -25294)"
home=$(getent passwd "$U" 2>/dev/null | cut -d: -f6); [ -n "$home" ] || home=$(awk -F: -v u="$U" '$1==u{print $6}' /etc/passwd)
rm -rf "$T" "$home/Library/Keychains" 2>/dev/null; [ -n "$SECD_ONLY" ] || rm -rf /private/var/db/mds/system/* /private/var/db/mds/messages 2>/dev/null; mkdir -p "$T"; chmod 777 "$T"
run_() { sh "$H/jobs-run.sh" "$L" "$R" "$U" "$T" "$1" 2>&1; }
case_() {	# name expected-file "client command"
	# a shared VM sometimes sends the client's look-ups to another launchd (the one of another test started a moment ago: nothing reaches this launchd, every answer is
	# -25291, errSecNotAvailable): such a run is repeated, up to 8 times with a pause
	n=0; while :; do
		run_ "$3" | sed -n '/^--- client/,/^--- launchd/p' | grep -E "$4" > "$T/$1.out" || true
		n=$((n+1)); [ $n -lt 8 ] && [ -s "$T/$1.out" ] && ! grep -v -e " -25291" "$T/$1.out" >/dev/null && { echo "retry $1 (no look-up reached launchd)"; sleep 5; continue; }; break
	done
	if diff -u "$H/$2" "$T/$1.out" > "$T/$1.diff"; then echo "PASS $1"; else echo "FAIL $1"; cat "$T/$1.diff"; fail=1; fi
}
sysctl kern.darwinator.entitlements=1 >/dev/null
# secd: the first start makes the key bag and the database (slow): one warm-up run, not compared
export JOBS="com.apple.secd"
run_ "$B/kcycle-e -d" >/dev/null 2>&1 || true
case_ secd-entitled   kcycle-entitled.expected   "$B/kcycle-e"                      '^(add|copy|update|delete)'
case_ secd-unsigned   kcycle-unsigned.expected   "$B/kcycle"                        '^(add|copy|update|delete)'
case_ secd-other-group kcycle-othergroup.expected "$B/kcycle-e -g other.group"      '^(add|copy|update|delete)'
case_ secd-own-group  kcycle-entitled.expected   "$B/kcycle-e -g pearos.kcycle"     '^(add|copy|update|delete)'
# the wire: an XPC dictionary with an unknown operation, as the Mac answers it (tests/xpcping.c: secd an empty dictionary, securityd_system {error: -909})
wire_() {	# name expected client-command
	run_ "$3" | sed -n '/^--- client/,/^--- launchd/p' | grep -E 'count|error' | sed 's/0x[0-9a-f]*//g;s/: >/>/;s/, transaction.*contents/, contents/' > "$T/$1.out"
	if diff -u "$H/$2" "$T/$1.out" > "$T/$1.diff"; then echo "PASS $1"; else echo "FAIL $1"; cat "$T/$1.diff"; fail=1; fi
}
[ -x "$B/xpcping" ] && wire_ secd-wire xpcping-secd.expected "$B/xpcping com.apple.securityd.xpc"
# the items with an access control (acl/*/add, copy, delete) need com.apple.CoreAuthentication.daemon (coreauthd, LocalAuthentication; not there yet): they answer -26276 here and are
# left out of the comparison; everything else must be the Mac's.  ACL=1 compares them too.
MX='^(acc|inet|sync|pref|many|upd|key)/|^acl/[^/]*/create'; [ -n "$ACL" ] && MX='^(acc|acl|inet|sync|pref|many|upd|key)/'
if [ -x "$B/kmatrix-e" ]; then
	run_ "$B/kmatrix-e" | sed -n '/^--- client/,/^--- launchd/p' | grep -E "$MX" > "$T/secd-matrix.out" || true; grep -E "$MX" "$H/kmatrix.expected" > "$T/secd-matrix.exp"
	if diff -u "$T/secd-matrix.exp" "$T/secd-matrix.out" > "$T/secd-matrix.diff"; then echo "PASS secd-matrix"; else echo "FAIL secd-matrix"; cat "$T/secd-matrix.diff"; fail=1; fi
fi
: > "$T/persist.out"
for a in -a -a -c; do run_ "$B/kcycle-e $a" | sed -n '/^--- client/,/^--- launchd/p' | grep -E '^(add|copy|delete)' >> "$T/persist.out" || true; done
if grep -a -r -q "persistent-secret" "$home/Library/Keychains"; then echo "FAIL the secret is readable in the keychain database"; fail=1; else echo "PASS secret not readable in keychain-2.db(-wal)"; fi
for a in -d -d -c; do run_ "$B/kcycle-e $a" | sed -n '/^--- client/,/^--- launchd/p' | grep -E '^(add|copy|delete)' >> "$T/persist.out" || true; done
if diff -u "$H/kcycle-persist.expected" "$T/persist.out" > "$T/persist.diff"; then echo "PASS secd-persist"; else echo "FAIL secd-persist"; cat "$T/persist.diff"; fail=1; fi
sysctl kern.darwinator.entitlements=$old >/dev/null
# securityd_system (/usr/libexec/securityd_system, optional): makes /Library/Keychains/system-keychain-2.db, so only when asked: SYSTEMKC=1
if [ -n "$SYSTEMKC" ] && [ -x "$R/usr/libexec/securityd_system" ] || [ -n "$SYSTEMKC" ] && [ -n "$SUBST" ]; then JOBS="com.apple.securityd.system" wire_ system-wire xpcping-system.expected "$B/xpcping com.apple.securityd.systemkeychain"; fi
[ -n "$SECD_ONLY" ] && exit $fail
# securityd (file keychains), started at load by its job
export JOBS="com.apple.securityd"
case_ securityd-kclegacy kclegacy.expected "$B/kclegacy $T/test.keychain" '^(Sec|status|value|file)'
# trustd: system anchors, the chain of www.apple.com as the server sent it (the Mac says evaluate: TRUSTED, tests/e2e/evidence/mac-26.7.2.txt)
if [ -f "$B/certs/leaf.der" ]; then
	export JOBS="com.apple.trustd"
	run_ "$B/trusteval -h www.apple.com $B/certs/leaf.der $B/certs/int.der" | sed -n '/^--- client/,/^--- launchd/p' | grep -E '^(evaluate|error)' > "$T/trustd.out" || true
	cat "$T/trustd.out"; grep -q "^evaluate: TRUSTED" "$T/trustd.out" && echo "PASS trustd www.apple.com" || { echo "FAIL trustd www.apple.com"; fail=1; }
fi
exit $fail

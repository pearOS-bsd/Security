#!/bin/sh
# The e2e cases on a pearOS VM with a trust store of your choice, without touching the system install and without killing anybody's launchd:
# our trustd (out/trustd of build.sh) is copied to a folder every user can enter (the job runs as _trustd, which cannot enter /root), run by a launchd of d with
# PEAROS_ANCHORS = RESOURCES/Anchors (Anchors.plist, ValidUpdate.plist and valid.sqlite3 are read from RESOURCES as Apple's OTAPKI reads them from Certificates.bundle).
#   sh vm-bundle.sh OUTDIR RESOURCES PKIDIR REALDIR  > out.txt        (OUTDIR: build.sh + tests/build.sh; LAUNCHD=path of d's launchd; VALID=a valid.sqlite3 to put in the vault,
#                                                                       REAL_ONLY=1 for the public sites only)
# Used for: the open 158 roots against the Mac's 290 + Anchors.plist (section 12 of docs TRUSTD-SECD.md), the Valid snapshot of the bundle, the Mac's current Valid database.
H="$(cd "$(dirname "$0")/../.." && pwd)"; O="$1"; R="$2"; P="$3"; REAL="$4"; L="${LAUNCHD:-/sbin/launchd}"
W="${WORK:-/var/tmp/trustd-e2e-work}"; T="$W/bin"; mkdir -p "$T" "$W/jobs"; chmod 755 "$W" "$T"
# another launchd (another test, another agent) may be running: wait for a quiet moment, never kill it
for i in $(seq 1 36); do pgrep -x launchd >/dev/null 2>&1 || break; sleep 5; done
pgrep -x launchd >/dev/null 2>&1 && { echo "a launchd is still running: not touching it" >&2; exit 3; }
cp "$O/trustd" "$T/trustd"; chmod 755 "$T/trustd"
for j in com.apple.trustd com.apple.trustd.agent; do
	src="$H/launchd/$j.plist"
	sed -e "s#<string>/usr/libexec/trustd</string>#<string>$T/trustd</string>#" \
	    -e "s#<key>WAIT4DEBUGGER</key>#<key>PEAROS_ANCHORS</key><string>$R/Anchors</string><key>PEAROS_SECLOG</key><string>1</string><key>WAIT4DEBUGGER</key>#" \
	    -e "s#<key>Umask</key>#$( [ $j = com.apple.trustd.agent ] && echo '<key>UserName</key><string>root</string>' )<key>Umask</key>#" "$src" > "$W/jobs/$j.plist"
done
V=/private/var/protected/trustd
rm -rf $V/*.sqlite3* $V/private/*; chown 282:282 $V; chmod 755 $V
[ -n "$VALID" ] && { cp "$VALID" $V/valid.sqlite3; chown 282:282 $V/valid.sqlite3; chmod 644 $V/valid.sqlite3; }
sed -i '' '/pki.pearos.example/d' /etc/hosts; echo "10.0.2.2 pki.pearos.example" >> /etc/hosts
"$L" "$W/jobs/com.apple.trustd.plist" "$W/jobs/com.apple.trustd.agent.plist" > "$W/launchd.log" 2>&1 &
LP=$!; sleep 3
for try in 1 2 3; do
	WAIT=${WAIT:-4} REAL_ONLY="$REAL_ONLY" sh "$H/tests/e2e/cases.sh" "$O/tests/trusteval" "$P" "$REAL" > "$W/cases.txt" 2>&1 || true
	grep -q -e "-26276" "$W/cases.txt" || break
done
cat "$W/cases.txt"
kill $LP 2>/dev/null; sleep 1; kill -9 $LP 2>/dev/null; pkill -9 -f "^$T/trustd" 2>/dev/null
grep -h "anchor files" "$W/launchd.log" | head -1 >&2
true

#!/bin/sh
# trustd in an image root (or on a pearOS VM as root): sh tests/install-check.sh [ROOT]      Exit 0 = all pass.  iso/build.sh runs it after install.sh.
# The files, the account and the vault the Mac has (checked with ls -leO / dscl on macOS 26.7.2), the two jobs of Apple, the system anchors.
R="${1:-}"; fail=0
ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
[ -x "$R/usr/libexec/trustd" ] && ok "/usr/libexec/trustd" || bad "/usr/libexec/trustd missing"
n=$(ls "$R/System/Library/Security/Certificates.bundle/Contents/Resources/Anchors" 2>/dev/null | wc -l | tr -d ' ')
[ "$n" -gt 100 ] && ok "$n system anchors" || bad "anchors: $n"
J="$R/usr/libexec/pearos/jobs"
for l in com.apple.trustd com.apple.trustd.agent; do
	[ -f "$J/$l.plist" ] && grep -q "<key>$l</key>" "$J/$l.plist" && ok "job $l (Mach service $l)" || bad "job $l"
done
grep -q "<string>_trustd</string>" "$J/com.apple.trustd.plist" && ok "the system job runs as _trustd" || bad "com.apple.trustd.plist: no UserName _trustd"
grep -q "@USER@" "$J/com.apple.trustd.agent.plist" && ok "the agent job runs as the console user (@USER@)" || bad "agent job has no @USER@"
grep -q "^_trustd:[^:]*:282:282:" "$R/etc/master.passwd" && ok "account _trustd 282:282" || bad "account _trustd"
grep -q "^_trustd:[^:]*:282:" "$R/etc/group" && ok "group _trustd 282" || bad "group _trustd"
V="$R/private/var/protected"
st() { stat -f "%u:%g %Lp" "$1" 2>/dev/null || stat -c "%u:%g %a" "$1" 2>/dev/null; }
[ "$(st $V)" = "0:0 755" ] && ok "$V root:wheel 755" || bad "$V: $(st $V)"
[ "$(st $V/trustd)" = "282:282 755" ] && ok "$V/trustd _trustd:_trustd 755" || bad "$V/trustd: $(st $V/trustd)"
[ "$(st $V/trustd/private)" = "0:0 777" ] && ok "$V/trustd/private root:wheel 777" || bad "$V/trustd/private: $(st $V/trustd/private)"
exit $fail

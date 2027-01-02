#!/bin/sh
# trustd, secd and securityd in an image root (or on a pearOS VM as root): sh tests/install-check.sh [ROOT]      Exit 0 = all pass.  iso/build.sh runs it after install.sh.
# secd and securityd are checked when installed (their files are there); KEYCHAIN=1 makes them required.
# The files, the account and the vault the Mac has (checked with ls -leO / dscl on macOS 26.7.2), the two jobs of Apple, the system anchors.
R="${1:-}"; fail=0
ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
[ -x "$R/usr/libexec/trustd" ] && ok "/usr/libexec/trustd" || bad "/usr/libexec/trustd missing"
n=$(ls "$R/System/Library/Security/Certificates.bundle/Contents/Resources/Anchors" 2>/dev/null | wc -l | tr -d ' ')
[ "$n" -gt 100 ] && ok "$n system anchors" || bad "anchors: $n"
for f in Anchors.plist EVRoots.plist TrustedCTLogs.plist CertificatePinning.plist; do
	[ -s "$R/System/Library/Security/Certificates.bundle/Contents/Resources/$f" ] && ok "$f" || bad "no $f"
done
J="$R/usr/libexec/pearos/jobs"
[ -x "$R/usr/libexec/trustdFileHelper" ] && ok "/usr/libexec/trustdFileHelper" || bad "/usr/libexec/trustdFileHelper missing"
for l in com.apple.trustd com.apple.trustd.agent com.apple.trustdFileHelper; do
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
# csparser.bundle: the code requirement parser of Security.framework (CSPARSER=1 makes it required)
P="$R/System/Library/Frameworks/Security.framework/Versions/A/PlugIns/csparser.bundle/Contents"
if [ -d "${P%/Contents}" ] || [ -n "$CSPARSER" ]; then
	[ -x "$P/MacOS/csparser" ] && [ -f "$P/Info.plist" ] && ok "Security.framework PlugIns/csparser.bundle" || bad "csparser.bundle missing"
fi
# checkpw: the password check of authd
if [ -x "$R/usr/libexec/authd" ]; then
	[ -f "$R/etc/pam.d/other" ] && ok "authd: /etc/pam.d/other" || bad "authd: /etc/pam.d/other missing (libpam cannot start the checkpw stack)"
	for m in pam_opendirectory pam_permit pam_deny pam_group pam_launchd pam_nologin pam_rootok pam_uwtmp; do [ -f "$R/usr/lib/pam/$m.so.2" ] && ok "/usr/lib/pam/$m.so.2" || bad "/usr/lib/pam/$m.so.2 missing"; done
	[ -x "$R/usr/libexec/authorizationhost" ] && [ -f "$R/usr/libexec/pearos/jobs/com.apple.security.authhost.plist" ] && ok "authd: authorizationhost and its job" || bad "authd: authorizationhost missing"
	grep -q "pam_opendirectory.so" "$R/etc/pam.d/checkpw" 2>/dev/null && ok "authd: /etc/pam.d/checkpw" || bad "authd: /etc/pam.d/checkpw missing"
fi
# authd: Apple's authorization daemon (com.apple.authd), root, on demand; the rights come from authorization.plist
if [ -x "$R/usr/libexec/authd" ] || [ -n "$KEYCHAIN" ]; then
	[ -x "$R/usr/libexec/authd" ] && ok "/usr/libexec/authd" || bad "/usr/libexec/authd missing"
	f="$J/com.apple.authd.plist"
	[ -f "$f" ] && grep -q "<key>com.apple.authd</key>" "$f" && ok "job com.apple.authd (Mach service com.apple.authd)" || bad "job com.apple.authd"
	grep -q "<string>/usr/libexec/authd</string>" "$f" 2>/dev/null && ok "authd job: ProgramArguments" || bad "authd job: ProgramArguments"
	grep -q "<key>UserName</key>" "$f" 2>/dev/null && bad "authd job has a UserName (root on the Mac)" || ok "the authd job runs as root"
	grep -q "<key>RunAtLoad</key>" "$f" 2>/dev/null && bad "com.apple.authd.plist has RunAtLoad (an XPC service starts on demand)" || ok "authd is started on demand"
	[ -f "$R/System/Library/Security/authorization.plist" ] && ok "/System/Library/Security/authorization.plist" || bad "authorization.plist missing"
fi
# secd: the keychain daemon (data protection keychain, com.apple.securityd.xpc), a per-user job of the console user
if [ -x "$R/usr/libexec/secd" ] || [ -n "$KEYCHAIN" ]; then
	[ -x "$R/usr/libexec/secd" ] && ok "/usr/libexec/secd" || bad "/usr/libexec/secd missing"
	f="$J/com.apple.secd.plist"
	[ -f "$f" ] && grep -q "<string>com.apple.secd</string>" "$f" && ok "job com.apple.secd" || bad "job com.apple.secd"
	for m in com.apple.securityd.xpc com.apple.securityd.general com.apple.securityd.sos com.apple.securityd.ckks com.apple.securityd.aps com.apple.security.octagon com.apple.security.escrow-update com.apple.security.kcsharing; do
		grep -q "<key>$m</key>" "$f" 2>/dev/null || bad "com.apple.secd.plist: no Mach service $m"
	done
	grep -q "<string>@USER@</string>" "$f" 2>/dev/null && ok "the secd job runs as the console user (@USER@)" || bad "secd job has no @USER@"
	grep -q "<key>RunAtLoad</key>" "$f" 2>/dev/null && bad "com.apple.secd.plist has RunAtLoad (the Mac starts secd on demand)" || ok "secd is started on demand (no RunAtLoad, as the Mac's)"
fi
# securityd_system: the system keychain daemon (com.apple.securityd.systemkeychain), root, started on demand
if [ -x "$R/usr/libexec/securityd_system" ]; then
	ok "/usr/libexec/securityd_system"
	f="$J/com.apple.securityd.system.plist"
	[ -f "$f" ] && grep -q "<key>com.apple.securityd.systemkeychain</key>" "$f" && ok "job com.apple.securityd.system (Mach service com.apple.securityd.systemkeychain)" || bad "job com.apple.securityd.system"
	grep -q "<string>/usr/libexec/securityd_system</string>" "$f" 2>/dev/null && ok "securityd_system job: ProgramArguments" || bad "securityd_system job: ProgramArguments"
	grep -q "<key>UserName</key>" "$f" 2>/dev/null && bad "securityd_system job has a UserName (root on the Mac)" || ok "the securityd_system job runs as root"
fi
# the keychain stasher agent, when it is installed: a job of the console user (a LaunchAgent on the Mac), the Mach service of the Mac's job
if [ -x "$R/usr/libexec/KeychainStasher" ]; then
	f="$J/com.apple.security.KeychainStasher.plist"
	[ -f "$f" ] && grep -q "<key>com.apple.security.KeychainStasher</key>" "$f" && ok "job com.apple.security.KeychainStasher" || bad "job com.apple.security.KeychainStasher"
	grep -q "<string>@USER@</string>" "$f" 2>/dev/null && ok "the stasher job runs as the console user (@USER@)" || bad "stasher job has no @USER@"
fi
# securityd: the file keychain daemon (com.apple.SecurityServer), root, started at load as the Mac's job is
if [ -x "$R/usr/sbin/securityd" ] || [ -n "$KEYCHAIN" ]; then
	[ -x "$R/usr/sbin/securityd" ] && ok "/usr/sbin/securityd" || bad "/usr/sbin/securityd missing"
	f="$J/com.apple.securityd.plist"
	[ -f "$f" ] && grep -q "<key>com.apple.SecurityServer</key>" "$f" && ok "job com.apple.securityd (Mach service com.apple.SecurityServer)" || bad "job com.apple.securityd"
	grep -q "<string>/usr/sbin/securityd</string>" "$f" 2>/dev/null && grep -q "<string>-i</string>" "$f" 2>/dev/null && ok "securityd runs as /usr/sbin/securityd -i" || bad "securityd job: ProgramArguments"
	grep -q "<key>UserName</key>" "$f" 2>/dev/null && bad "securityd job has a UserName (root on the Mac)" || ok "the securityd job runs as root"
	grep -q "<key>RunAtLoad</key>" "$f" 2>/dev/null && ok "securityd job has RunAtLoad (as the Mac's)" || bad "securityd job: no RunAtLoad"
	[ -x "$R/usr/sbin/systemkeychain" ] && ok "/usr/sbin/systemkeychain" || bad "/usr/sbin/systemkeychain missing"
	[ -f "$J/com.apple.systemkeychain.plist" ] && ok "job com.apple.systemkeychain" || bad "job com.apple.systemkeychain"
	[ -d "$R/private/var/db" ] && ok "/private/var/db" || bad "/private/var/db missing"
	case "$(st $R/private/var/db/mds)" in "0:0 777"|"0:0 1777") [ -k "$R/private/var/db/mds" ] && ok "/private/var/db/mds root 1777 (sticky)" || bad "/private/var/db/mds: not sticky";; *) bad "/private/var/db/mds: $(st $R/private/var/db/mds)";; esac
	[ ! -e "$R/private/var/db/mds/system" ] && ok "no /private/var/db/mds/system (the Mac has none: MDS reads the databases of the framework)" || bad "/private/var/db/mds/system exists (the Mac has none)"
	[ "$(st $R/private/var/db/keybags)" = "0:0 755" ] && ok "/private/var/db/keybags root 755" || bad "/private/var/db/keybags: $(st $R/private/var/db/keybags)"
	[ "$(st $R/private/var/db/SystemKeys)" = "0:0 700" ] && ok "/private/var/db/SystemKeys root 700 (as the Mac's)" || bad "/private/var/db/SystemKeys: $(st $R/private/var/db/SystemKeys)"
	[ "$(st $R/Library/Keychains)" = "0:0 755" ] && ok "/Library/Keychains root 755" || bad "/Library/Keychains: $(st $R/Library/Keychains)"
fi
exit $fail

#!/bin/sh
# sh install.sh OUTDIR [ROOT]: what build.sh made, at the Mac's paths under ROOT (default /).  The jobs go to pearOS' job folder.
# Also the account and the data vault of the system trustd, as the Mac has them (ls -leO of macOS 26.7.2):
#   _trustd (282), group _trustd (282), home /var/empty;  /private/var/protected  root:wheel 0755;  .../trustd  _trustd:_trustd 0755;  .../trustd/private  root:wheel 0777
set -e
H="$(cd "$(dirname "$0")" && pwd)"; O="${1:?build output}"; R="${2:-}"
mkdir -p "$R/usr/libexec/pearos/jobs" "$R/System/Library/Security"
install -m 755 "$O/trustd" "$R/usr/libexec/trustd"
rm -rf "$R/System/Library/Security/Certificates.bundle"; cp -R "$O/Certificates.bundle" "$R/System/Library/Security/"
install -m 644 "$H"/launchd/*.plist "$R/usr/libexec/pearos/jobs/"
# the agent is a LaunchAgent on the Mac (launchd runs it in the user's session); pearOS' launchd runs a job as the UserName, and the image fills @USER@ with the console user
sed 's#<key>Umask</key>#<key>UserName</key><string>@USER@</string><key>Umask</key>#' "$H/launchd/com.apple.trustd.agent.plist" > "$R/usr/libexec/pearos/jobs/com.apple.trustd.agent.plist"
PW="pw"; [ -z "$R" ] || PW="pw -R $R"
if command -v pw >/dev/null 2>&1 && { [ -z "$R" ] || [ -f "$R/etc/master.passwd" ]; }; then
	$PW groupshow _trustd >/dev/null 2>&1 || $PW groupadd _trustd -g 282
	$PW usershow _trustd >/dev/null 2>&1 || $PW useradd _trustd -u 282 -g 282 -c trustd -d /var/empty -s /usr/bin/false
else echo "NOTE: no pw(8) or no $R/etc/master.passwd yet: the account _trustd (282, group 282, /var/empty, /usr/bin/false) has to be made by the caller (the ids are numeric in the folders below)"; fi
V="$R/private/var/protected"
mkdir -p "$V/trustd/private"
chown 0:0 "$V"; chmod 755 "$V"
chown 282:282 "$V/trustd" 2>/dev/null || echo "NOTE: could not chown $V/trustd to 282 (not root?)"; chmod 755 "$V/trustd"
chown 0:0 "$V/trustd/private" 2>/dev/null || true; chmod 777 "$V/trustd/private"

# secd (build-secd.sh), when it was built: the keychain daemon and its job
if [ -x "$O/secd" ]; then install -m 755 "$O/secd" "$R/usr/libexec/secd"; else rm -f "$R/usr/libexec/pearos/jobs/com.apple.secd.plist"; fi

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

# secd (build-secd.sh), when it was built: the keychain daemon and its job.  On the Mac it is a LaunchAgent (launchd runs it in the user's session, as that user: its database and
# key bag are in the user's ~/Library/Keychains); pearOS' launchd runs a job as the UserName, so the image fills @USER@ with the console user, as for the trustd agent
if [ -x "$O/secd" ]; then
	install -m 755 "$O/secd" "$R/usr/libexec/secd"
	sed 's#<key>Umask</key>#<key>UserName</key><string>@USER@</string><key>Umask</key>#' "$H/launchd/com.apple.secd.plist" > "$R/usr/libexec/pearos/jobs/com.apple.secd.plist"
else rm -f "$R/usr/libexec/pearos/jobs/com.apple.secd.plist"; fi
# securityd_system (SYSTEM=1 sh build-secd.sh): the system keychain daemon (com.apple.securityd.systemkeychain, /Library/Keychains/system-keychain-2.db), root, Apple's job unchanged
# (the Mac's /System/Library/LaunchDaemons/com.apple.securityd.system.plist: no RunAtLoad, started when a client asks)
if [ -x "$O/securityd_system" ]; then
	install -m 755 "$O/securityd_system" "$R/usr/libexec/securityd_system"
	mkdir -p "$R/Library/Keychains"; chown 0:0 "$R/Library/Keychains" 2>/dev/null || true; chmod 755 "$R/Library/Keychains"
else rm -f "$R/usr/libexec/pearos/jobs/com.apple.securityd.system.plist"; fi

# securityd (securityd/build.sh, built in SECURITYD_OUT, default OUTDIR/securityd-out), when it was built: the daemon of the file keychains (com.apple.SecurityServer) and its job,
# as root like the Mac's /System/Library/LaunchDaemons/com.apple.securityd.plist.  The folders it uses, with the owners and modes of its source (libsecurity_mds/lib/MDSSession.cpp):
# /private/var/db/mds 1777 root, mds/system 0755 root (the MDS databases are made in them from the framework's resources: mdsDirectory.db, mdsObject.db, *.mdsinfo);
# /Library/Keychains 0755 root (System.keychain, the system file keychains).  The code names /private/var/db/mds itself (the Mac has /var -> private/var; the image has both as real
# folders, /private/var/db from iso's layout of the Mac).
SD="${SECURITYD_OUT:-$O/securityd-out}"
if [ -x "$SD/securityd" ]; then
	mkdir -p "$R/usr/sbin" "$R/Library/Keychains"
	install -m 755 "$SD/securityd" "$R/usr/sbin/securityd"
	mkdir -p "$R/private/var/db/mds/system"
	chown 0:0 "$R/private/var/db/mds" "$R/private/var/db/mds/system" "$R/Library/Keychains" 2>/dev/null || echo "NOTE: could not chown the securityd folders to root (not root?)"
	chmod 1777 "$R/private/var/db/mds"; chmod 755 "$R/private/var/db/mds/system" "$R/Library/Keychains"
else rm -f "$R/usr/libexec/pearos/jobs/com.apple.securityd.plist"; fi

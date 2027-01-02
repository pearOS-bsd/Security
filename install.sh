#!/bin/sh
# sh install.sh OUTDIR [ROOT]: what build.sh made, at the Mac's paths under ROOT (default /).  The jobs go to pearOS' job folder.
# Also the account and the data vault of the system trustd, as the Mac has them (ls -leO of macOS 26.7.2):
#   _trustd (282), group _trustd (282), home /var/empty;  /private/var/protected  root:wheel 0755;  .../trustd  _trustd:_trustd 0755;  .../trustd/private  root:wheel 0777
set -e
H="$(cd "$(dirname "$0")" && pwd)"; O="${1:?build output}"; R="${2:-}"
mkdir -p "$R/usr/libexec/pearos/jobs" "$R/System/Library/Security"
install -m 755 "$O/trustd" "$R/usr/libexec/trustd"
[ ! -x "$O/trustdFileHelper" ] || install -m 755 "$O/trustdFileHelper" "$R/usr/libexec/trustdFileHelper"	# the helper that repairs the owner of trustd's files (job: com.apple.trustdFileHelper, root, on demand)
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

# csparser.bundle (csparser/build.sh), when it was built: the code requirement parser that Security.framework loads from its PlugIns folder, at Apple's path.  Without it
# SecRequirementCreateWithString answers -50 (the framework's PlugIns link to Versions/Current/PlugIns is part of the image's layout)
if [ -d "$O/csparser.bundle" ]; then
	P="$R/System/Library/Frameworks/Security.framework/Versions/A/PlugIns"
	mkdir -p "$P"; rm -rf "$P/csparser.bundle"; cp -R "$O/csparser.bundle" "$P/"
fi

# authd (build-authd.sh), when it was built: Apple's authorization daemon (the XPC service com.apple.authd of Security.framework, root, on demand) and its rights database source.
# The Mac has the program inside Security.framework (authd.xpc); pearOS' Security.framework is the Mac's, so the program is /usr/libexec/authd and launchd gets a job for the name.
# authd makes /var/db/auth.db (the Mac's path and schema) from authorization.plist at its first start (Apple's file of the open source, the same rights and rules as the Mac's)
if [ -x "$O/authd" ]; then
	install -m 755 "$O/authd" "$R/usr/libexec/authd"
	install -m 644 "$H/upstream/apple-Security/OSX/authd/authorization.plist" "$R/System/Library/Security/authorization.plist"
	mkdir -p "$R/private/var/db" "$R/private/var/log"
	install -m 755 "$O/authorizationhost" "$R/usr/libexec/authorizationhost"
	install -m 644 "$H/launchd/com.apple.security.authhost.plist" "$R/usr/libexec/pearos/jobs/com.apple.security.authhost.plist"
else rm -f "$R/usr/libexec/pearos/jobs/com.apple.authd.plist"; fi

# pam_opendirectory (build-pam.sh) and the Mac's PAM stack "checkpw": how checkpw(), so authd, verifies a password (Apple's libpam loads /usr/lib/pam/<module>.2)
if [ -f "$O/pam_opendirectory.so.2" ]; then
	mkdir -p "$R/usr/lib/pam" "$R/private/etc/pam.d" "$R/etc/pam.d"
	for m in pam_opendirectory pam_permit pam_deny pam_group pam_launchd pam_nologin pam_rootok pam_uwtmp; do install -m 555 "$O/$m.so.2" "$R/usr/lib/pam/$m.so.2"; done
	install -m 644 "$H/pam.d/checkpw" "$R/private/etc/pam.d/checkpw"
	[ "$R/etc/pam.d" -ef "$R/private/etc/pam.d" ] || install -m 644 "$H/pam.d/checkpw" "$R/etc/pam.d/checkpw"
	# the Mac's /etc/pam.d/other: libpam completes checkpw (auth and account only) from it, and without an "other" pam_start ends in PAM_SYSTEM_ERR, so authd refuses the right
	# password.  One that is there stays (a base whose libpam has no folder of its own has FreeBSD's file at this path).
	for d in private/etc etc; do [ -f "$R/$d/pam.d/other" ] || install -m 644 "$H/pam.d/other" "$R/$d/pam.d/other"; done
fi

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

# the keychain stasher agent (build-stasher.sh): a LaunchAgent on the Mac, here a job of the console user like secd; the key it holds is an item in that user's secd database
if [ -x "$O/KeychainStasher" ]; then
	install -m 755 "$O/KeychainStasher" "$R/usr/libexec/KeychainStasher"
	sed 's#<key>Label</key>#<key>UserName</key><string>@USER@</string><key>Label</key>#' "$H/launchd/com.apple.security.KeychainStasher.plist" > "$R/usr/libexec/pearos/jobs/com.apple.security.KeychainStasher.plist"
else rm -f "$R/usr/libexec/pearos/jobs/com.apple.security.KeychainStasher.plist"; fi

# securityd (securityd/build.sh, built in SECURITYD_OUT, default OUTDIR/securityd-out), when it was built: the daemon of the file keychains (com.apple.SecurityServer) and its job,
# as root like the Mac's /System/Library/LaunchDaemons/com.apple.securityd.plist.  The folders it uses, with the owners and modes of its source (libsecurity_mds/lib/MDSSession.cpp):
# /private/var/db/mds 1777 root (the Mac has only mds/messages in it, made at run time; there is no mds/system: libsecurity_mds/lib/MDSSession.cpp uses the prebuilt mdsDirectory.db and
# mdsObject.db of Security.framework/Resources and skips the install, "MDS_SYSTEM_DB_DIR_RO"; macdeps/framework-resources.sh brings them from the Mac);
# /Library/Keychains 0755 root (System.keychain, the system file keychains).  The code names /private/var/db/mds itself (the Mac has /var -> private/var; the image has both as real
# folders, /private/var/db from iso's layout of the Mac).
SD="${SECURITYD_OUT:-$O/securityd-out}"
if [ -x "$SD/securityd" ]; then
	mkdir -p "$R/usr/sbin" "$R/Library/Keychains"
	install -m 755 "$SD/securityd" "$R/usr/sbin/securityd"
	mkdir -p "$R/private/var/db/mds"
	chown 0:0 "$R/private/var/db/mds" "$R/Library/Keychains" 2>/dev/null || echo "NOTE: could not chown the securityd folders to root (not root?)"
	chmod 1777 "$R/private/var/db/mds"; chmod 755 "$R/Library/Keychains"
	# the keybag of src/securityd/keybag.c (user-UID.kb, stash-UID.kb: root only, in the folder where the Mac keeps persona.kb) and the protected entropy of the login keychains
	# (derivedentropy.cpp: /var/db/SystemKeys, mkdir 0700 by securityd itself, files 0666 made under umask 0 as on the Mac)
	mkdir -p "$R/private/var/db/keybags" "$R/private/var/db/SystemKeys"
	chown 0:0 "$R/private/var/db/keybags" "$R/private/var/db/SystemKeys" 2>/dev/null || true
	chmod 755 "$R/private/var/db/keybags"; chmod 700 "$R/private/var/db/SystemKeys"
else rm -f "$R/usr/libexec/pearos/jobs/com.apple.securityd.plist"; fi
# systemkeychain (Apple's security_systemkeychain, built by securityd/build.sh): makes /Library/Keychains/System.keychain and its key /var/db/SystemKey when they are missing
if [ -x "$SD/systemkeychain" ] && [ -x "$SD/securityd" ]; then
	install -m 755 "$SD/systemkeychain" "$R/usr/sbin/systemkeychain"
	mkdir -p "$R/var/db"
else rm -f "$R/usr/libexec/pearos/jobs/com.apple.systemkeychain.plist"; fi

#!/bin/sh
# Password authentication end to end on a pearOS VM, as root: a private launchd with authd and our opendirectoryd (d/darwin/opendirectoryd, on account files of its own:
# nothing of the system's accounts is changed), Apple's Security.framework as the client (tests/authd/authcred.c), Apple's libpam with our build of pam_opendirectory.
#   SCHEMA=d/darwin/opendirectoryd/request-schema.plist sh tests/authd/password-run.sh LAUNCHD OUTDIR OPENDIRECTORYD WORKDIR     OUTDIR: build.sh + build-authd.sh + build-pam.sh + tests/authd/build.sh
# Accounts: auadmin (in admin, gid 80) and auplain (not), both with the password au-Pw-1.  Puts /usr/lib/pam/pam_opendirectory.so.2 and /etc/pam.d/checkpw
# when they are not there and removes what it put.  NOTE: darwinator has one system bootstrap port: never while another launchd runs.
set -e
L="$1"; O="$2"; OD="$3"; T="$4"; H="$(cd "$(dirname "$0")/../.." && pwd)"
mkdir -p "$T"; chmod 755 "$T"; cp "$O/tests/authcred" "$O/tests/pamtest" "$O/authorizationhost" "$OD" "$T/"; cd "$T"; rm -f authd.log od.log launchd.log client.out client.done
PUT=""
[ -f /usr/lib/pam/pam_opendirectory.so.2 ] || { mkdir -p /usr/lib/pam; install -m 555 "$O/pam_opendirectory.so.2" /usr/lib/pam/; PUT="$PUT /usr/lib/pam/pam_opendirectory.so.2"; }
[ -f /usr/lib/pam/pam_permit.so.2 ] || { install -m 555 "$O/pam_permit.so.2" /usr/lib/pam/; PUT="$PUT /usr/lib/pam/pam_permit.so.2"; }
[ -f /etc/pam.d/checkpw ] || { install -m 644 "$H/pam.d/checkpw" /etc/pam.d/checkpw; PUT="$PUT /etc/pam.d/checkpw"; }
[ -f /System/Library/Security/authorization.plist ] || { mkdir -p /System/Library/Security; cp "$H/upstream/apple-Security/OSX/authd/authorization.plist" /System/Library/Security/; PUT="$PUT /System/Library/Security/authorization.plist"; }
# CFOpenDirectory needs the request schema (d/darwin/opendirectoryd/request-schema.plist, or the Mac's file)
[ -f /System/Library/OpenDirectory/request-schema.plist ] || { mkdir -p /System/Library/OpenDirectory; install -m 644 "${SCHEMA:?the request-schema.plist of d/darwin/opendirectoryd}" /System/Library/OpenDirectory/request-schema.plist; PUT="$PUT /System/Library/OpenDirectory/request-schema.plist"; }
HASH='$6$aupwsalt$KikiHHL1TnHfAtAvAIJHQMc36tY71nyesEfqdv9WPsP09E13x7surzyjIWXkga5KM/AtFPL736Zy0EpjtsM04.'	# au-Pw-1, as FreeBSD writes it
printf 'root:*:0:0:System Administrator:/root:/bin/sh\nauadmin:*:902:20::/var/empty:/bin/sh\nauplain:*:903:20::/var/empty:/bin/sh\nnobody:*:65534:65534::/nonexistent:/bin/sh\n' > passwd
printf 'wheel:*:0:root\nstaff:*:20:\nadmin:*:80:root,auadmin\n' > group
printf 'root:*:0:0::0:0:System Administrator:/root:/bin/sh\nauadmin:%s:902:20::0:0::/var/empty:/bin/sh\nauplain:%s:903:20::0:0::/var/empty:/bin/sh\n' "$HASH" "$HASH" > master.passwd
chmod 600 master.passwd
sh "$H/tests/authd/job.sh" "$O/authd" "$T" > "$T/com.apple.authd.plist"
S=""; for s in libinfo membership api; do S="$S<key>com.apple.system.opendirectoryd.$s</key><true/>"; done
cat > od.plist <<P
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Label</key><string>com.apple.opendirectoryd</string>
<key>ProgramArguments</key><array><string>$T/$(basename "$OD")</string><string>-v</string><string>passwd=$T/passwd</string><string>group=$T/group</string><string>master=$T/master.passwd</string></array>
<key>MachServices</key><dict>$S</dict><key>StandardErrorPath</key><string>$T/od.log</string></dict></plist>
P
sed "s#/usr/libexec/authorizationhost#$T/authorizationhost#" "$H/launchd/com.apple.security.authhost.plist" > authhost.plist
cat > client.sh <<C
#!/bin/sh
sleep ${DELAY:-3}
for a in "auadmin au-Pw-1" "auplain au-Pw-1" "au-nosuchuser au-Pw-1"; do echo "== \${a% *}"; $T/authcred \$a; done > $T/client.out 2>&1
echo "== as a user" >> $T/client.out
for a in "auadmin au-Pw-1" "auplain au-Pw-1" "au-nosuchuser au-Pw-1"; do echo "== \${a% *}"; su -m nobody -c "$T/authcred \$a"; done >> $T/client.out 2>&1
for a in "auadmin au-Pw-1" "auadmin wrong" "au-nosuchuser x"; do echo "== pam \${a% *}"; $T/pamtest \$a; done > $T/pam.out 2>&1
touch $T/client.done
C
chmod 755 client.sh
"$L" "$T/od.plist" "$T/com.apple.authd.plist" "$T/authhost.plist" "$T/client.sh" > launchd.log 2>&1 &
LP=$!
i=0; while [ ! -f client.done ] && [ $i -lt ${WAIT:-90} ]; do sleep 1; i=$((i+1)); done
pkill -9 -P $LP 2>/dev/null || true
kill -9 $LP 2>/dev/null || true
pkill -9 -f "^($O/authd|$T/)" 2>/dev/null || true
[ -z "$PUT" ] || rm -f $PUT
cat client.out 2>/dev/null
echo "--- pam"; cat pam.out
# the Mac's output for the same calls (macOS 26.7.2; password-mac.txt): every line must be the same
sed 's/^== alex$/== auadmin/' "$H/tests/authd/password-mac.txt" | diff - client.out && echo "SAME AS THE MAC"
echo "--- od.log"; tail -${STAIL:-40} od.log 2>/dev/null
echo "--- authd.log"; tail -${STAIL:-40} authd.log 2>/dev/null | cut -c1-220

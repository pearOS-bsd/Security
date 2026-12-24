#!/bin/sh
# tsettings-cases.sh on a pearOS VM, as root: our trustd, authd, securityd (the CDSA modules of Security.framework need it), powerd (authd takes a power
# assertion and waits for ever without it) and notifyd (trustd learns of new trust settings from a notification), all under one launchd of d.
#   sh tsettings-vm.sh OUTDIR BINDIR RESOURCES     OUTDIR: build.sh + tests/build.sh output; BINDIR: authd securityd powerd notifyd launchd pcodesign.py;
#                                                  RESOURCES: Certificates.bundle/Contents/Resources.  kern.darwinator.entitlements must be 1.
set -e
H="$(cd "$(dirname "$0")/../.." && pwd)"; O="$1"; B="$2"; R="$3"; T="${WORK:-/var/tmp/sec-tsettings}"; W="$T/run"
rm -rf "$T"; mkdir -p "$W/bin" "$T/pki" "$T/jobs"
sh "$H/tests/e2e/tsettings-pki.sh" "$T/pki"
cp "$O/tests/tsettings" "$W/bin/"; python3 "$B/pcodesign.py" -e "$H/tests/e2e/tsettings.entitlements" -i tsettings "$W/bin/tsettings"
cp "$B/authd" "$B/securityd" "$B/powerd" "$B/notifyd" "$T/jobs/"; cp "$H/tests/e2e/tsettings-cases.sh" "$T/"
job() { printf '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>Label</key><string>%s</string><key>ProgramArguments</key><array><string>%s</string>%s</array><key>MachServices</key><dict><key>%s</key><true/></dict></dict></plist>\n' "$1" "$2" "$3" "$4" > "$T/jobs/$1.plist"; }
job com.apple.securityd "$T/jobs/securityd" "<string>-i</string>" com.apple.SecurityServer
job com.apple.powerd "$T/jobs/powerd" "" com.apple.PowerManagement.control
job com.apple.notifyd "$T/jobs/notifyd" "" com.apple.system.notification_center
sh "$H/tests/authd/job.sh" "$T/jobs/authd" "$T/jobs" > "$T/jobs/com.apple.authd.plist"
chmod -R a+rX "$T"
rm -f /private/var/protected/trustd/private/Admin.plist
J="$T/jobs"
LAUNCHD="$B/launchd" WORK="$W" CUSER=root WAIT=200 EXTRAJOBS="$J/com.apple.authd.plist $J/com.apple.securityd.plist $J/com.apple.powerd.plist $J/com.apple.notifyd.plist" \
	CASES="sh $T/tsettings-cases.sh $W/bin/tsettings $W/bin/trusteval $T/pki" sh "$H/tests/e2e/vm-job.sh" "$O" "$R" "$T/pki" ""
pkill -9 -f "^$T/" || true

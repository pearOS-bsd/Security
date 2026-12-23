#!/bin/sh
# The e2e trust cases on a pearOS VM, as root: trustd installed the way the image has it (install.sh: /usr/libexec/trustd, Certificates.bundle, the account _trustd, the data vault),
# the two jobs of Apple loaded into a launchd of d, and a plain Mac program (tests/trusteval, Apple's Security.framework from the cache) asking for com.apple.trustd.
#   sh vm.sh OUTDIR(build.sh + tests/build.sh) WORKDIR PKIDIR [REALDIR]  > out.txt     LAUNCHD=/path/to/launchd (d/darwin/launchd, built)
H="$(cd "$(dirname "$0")/../.." && pwd)"; O="$1"; W="$2"; P="$3"; R="$4"; L="${LAUNCHD:-/sbin/launchd}"
set -e
sh "$H/install.sh" "$O" >&2
J="$W/jobs"; mkdir -p "$J"; cp /usr/libexec/pearos/jobs/com.apple.trustd.plist "$J/"; sed "s/@USER@/root/" /usr/libexec/pearos/jobs/com.apple.trustd.agent.plist > "$J/com.apple.trustd.agent.plist"; rm -f /usr/libexec/pearos/jobs/com.apple.trustd.plist /usr/libexec/pearos/jobs/com.apple.trustd.agent.plist
rm -rf /private/var/protected/trustd/*.sqlite3* /private/var/protected/trustd/private/*; chown 282:282 /private/var/protected/trustd; chmod 755 /private/var/protected/trustd
sed -i '' '/pki.pearos.example/d' /etc/hosts; echo "10.0.2.2 pki.pearos.example" >> /etc/hosts
pkill -x launchd 2>/dev/null || true; sleep 1
"$L" "$J/com.apple.trustd.plist" "$J/com.apple.trustd.agent.plist" > "$W/launchd.log" 2>&1 &
LP=$!; sleep 3
for try in 1 2 3; do
	if [ -n "$SSRF" ]; then sh "$H/tests/e2e/ssrf.sh" "$O/tests/trusteval" "/root/trustd/ssrf-pki" > "$W/cases.txt" 2>&1; break; fi
	WAIT=${WAIT:-4} sh "$H/tests/e2e/cases.sh" "$O/tests/trusteval" "$P" "$R" > "$W/cases.txt" 2>&1 || true
	grep -q -e "-26276" "$W/cases.txt" || break	# trustd was not up yet (first start: its databases): again
done
cat "$W/cases.txt"
kill -9 $LP 2>/dev/null || true; pkill -9 -f "^/usr/libexec/trustd" 2>/dev/null || true

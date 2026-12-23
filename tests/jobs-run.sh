#!/bin/sh
# The keychain jobs as the image has them, loaded into a launchd of d (not started by hand), then one client program of a user.  On the pearOS VM, as root, darwinator loaded,
# the Mac's dyld cache in place, trustd / secd / securityd installed by install.sh (ROOT is / on the VM, or a root made by it: the plists name /usr/libexec/secd, so the programs
# must be there).  The jobs are the installed plists with @USER@ = USER, as iso's wsbsd_macstack does; the client runs as USER, as a job of the same launchd.
#   sh tests/jobs-run.sh LAUNCHD ROOT USER WORKDIR "client command"      JOBS="labels" (default: the four), WAIT=seconds (default 150), SUBST="sed expression" (for example to point /usr/libexec/secd at a build)
# Only the launchd started here and its children are killed (no kill by name: a shared VM has other launchds and secd/trustd/securityd of other tests).
# Prints the client's output, then the launchd lines about the jobs.  WORKDIR must be reachable by USER (not under /root).
set -e
L="$1"; R="$2"; U="$3"; T="$4"; CMD="$5"; J="$R/usr/libexec/pearos/jobs"
mkdir -p "$T/jobs"; chmod 777 "$T";   # the client (USER) writes client.done and its output here
rm -f "$T/client.done" "$T/client.out" "$T/launchd.log"
list=""
for l in ${JOBS:-com.apple.trustd com.apple.trustd.agent com.apple.secd com.apple.securityd}; do
	[ -f "$J/$l.plist" ] || { echo "no job $J/$l.plist"; exit 1; }
	sed -e "s/@USER@/$U/g" ${SUBST:+-e "$SUBST"} "$J/$l.plist" > "$T/jobs/$l.plist"; list="$list $T/jobs/$l.plist"
done
printf '#!/bin/sh\n%s\ntouch %s/client.done\n' "$CMD" "$T" > "$T/client.sh"; chmod 755 "$T/client.sh"
cat > "$T/jobs/test.client.plist" <<P
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Label</key><string>test.client</string><key>UserName</key><string>$U</string><key>RunAtLoad</key><true/>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>$T/client.sh</string></array>
<key>StandardOutPath</key><string>$T/client.out</string><key>StandardErrorPath</key><string>$T/client.out</string></dict></plist>
P
( cd /tmp; exec "$L" $list "$T/jobs/test.client.plist" ) > "$T/launchd.log" 2>&1 &
LP=$!
i=0; while [ ! -f "$T/client.done" ] && [ $i -lt "${WAIT:-150}" ]; do sleep 1; i=$((i+1)); done
pkill -9 -P $LP 2>/dev/null || true; kill -9 $LP 2>/dev/null || true	# the jobs of this launchd only: other launchds and daemons on a shared VM stay
echo "--- client"; cat "$T/client.out" 2>/dev/null
echo "--- launchd"; grep -E "job|started|exited|cannot|bootstrap of" "$T/launchd.log" | cut -c1-200 | tail -${LINES_OUT:-25}
[ -f "$T/client.done" ]

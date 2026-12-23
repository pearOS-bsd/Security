#!/bin/sh
# On the pearOS VM, as root (darwinator loaded, the Mac's dyld cache in place): a private launchd with our jobs, then one test program in it.
#   sh tests/run.sh LAUNCHD OUTDIR TESTDIR "program args"      (TESTDIR holds the Mach-O test programs and the certificates)
set -e
H="$(cd "$(dirname "$0")/.." && pwd)"; LAUNCHD="$1"; O="$2"; T="$3"; CMD="$4"
for n in com.apple.trustd.agent com.apple.trustd; do
	agent=""; runatload="<key>RunAtLoad</key><true/>"	# the system trustd starts at once (its database set-up takes a few seconds); the agent only when asked
	[ $n = com.apple.trustd.agent ] && { agent="<string>--agent</string>"; runatload=""; }
	cat > "$T/$n.plist" <<P
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>$n</string>
$runatload
<key>MachServices</key><dict><key>$n</key><true/></dict>
<key>ProgramArguments</key><array><string>$O/trustd</string>$agent</array>
<key>EnvironmentVariables</key><dict><key>PEAROS_SECLOG</key><string>1</string><key>PEAROS_SSRF_ENFORCE</key><string>0</string><key>PEAROS_ANCHORS</key><string>$O/Certificates.bundle/Contents/Resources/Anchors</string></dict>
<key>StandardErrorPath</key><string>$T/$n.log</string>
<key>StandardOutPath</key><string>$T/$n.log</string>
</dict></plist>
P
	rm -f "$T/$n.log"
done
cd "$T"
"$LAUNCHD" "$T/com.apple.trustd.agent.plist" "$T/com.apple.trustd.plist" "$CMD" > "$T/launchd.log" 2>&1 &
L=$!
sleep "${WAIT:-12}"
if [ -n "$DEBUG" ]; then for p in $(pgrep -f "^$O/trustd"); do ps -o pid,state,time,command -p $p; procstat -kk $p; done; fi
kill -9 $L 2>/dev/null || true
pkill -9 -f "^$O/trustd" 2>/dev/null || true
cat "$T/launchd.log"
for f in "$T"/com.apple.trustd*.log; do [ -f "$f" ] && { echo "--- $f"; tail -20 "$f" | cut -c1-200; }; done
true

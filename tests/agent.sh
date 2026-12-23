#!/bin/sh
# The per-user trustd (com.apple.trustd.agent) on the pearOS VM, as root: the agent runs as a user, with its own files in that user's Library, and a program of
# that user in the Aqua session (launchd says so: the Security.framework then asks the agent, not the system trustd) gets its answer from it.
#   sh tests/agent.sh LAUNCHD OUTDIR TESTDIR [UID]      (TESTDIR must be reachable by the user: not under /root)
set -e
H="$(cd "$(dirname "$0")/.." && pwd)"; LAUNCHD="$1"; O="$2"; T="$3"; U="${4:-501}"; MODE="${5:-agent}"	# MODE=system: the client of the user asks com.apple.trustd, and that job runs as the user too (isolates the user-to-user message path)
mkdir -p "$T/home" && cp "$O/trustd" "$O/tests/trusteval" "$T/" && rm -rf "$T/Anchors" && cp -R "$O/Certificates.bundle/Contents/Resources/Anchors" "$T/Anchors"
[ -d "$T/pki" ] || sh "$H/tests/revocation/pki.sh" "$T/pki" >/dev/null
chown -R "$U" "$T/home"; chmod -R a+rX "$T"
for n in com.apple.trustd.agent com.apple.trustd; do
	agent=""; user=""; home="/var/empty"
	[ $n = com.apple.trustd ] && [ "$MODE" = system ] && { user="<key>UserName</key><string>$U</string>"; home="$T/home"; }
	[ $n = com.apple.trustd.agent ] && { agent="<string>--agent</string>"; user="<key>UserName</key><string>${JOBUSER:-$U}</string>"; home="$T/home"; }
	cat > "$T/$n.plist" <<P
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>$n</string>
$user
<key>RunAtLoad</key><true/>
<key>MachServices</key><dict><key>$n</key><true/></dict>
<key>ProgramArguments</key><array><string>$T/trustd</string>$agent</array>
<key>EnvironmentVariables</key><dict><key>PEAROS_SECLOG</key><string>1</string><key>PEAROS_SSRF_ENFORCE</key><string>0</string><key>PEAROS_ANCHORS</key><string>$T/Anchors</string><key>HOME</key><string>$home</string></dict>
<key>StandardErrorPath</key><string>$T/$n.log</string>
<key>StandardOutPath</key><string>$T/$n.log</string>
</dict></plist>
P
	rm -f "$T/$n.log"
done
chmod 644 "$T"/*.plist
cd "$T"
echo "-u $U -a pki/ca.der -R12 pki/good.der" > args
( cd pki && exec openssl ocsp -index index.txt -CA ca.pem -rsigner ca.pem -rkey ca.key -port 8888 -ndays 1 ) > "$T/ocsp.log" 2>&1 &
R=$!
sleep 1
"$LAUNCHD" "$T/com.apple.trustd.agent.plist" "$T/com.apple.trustd.plist" "$T/trusteval @args $([ "$MODE" = system ] || echo agent)" > "$T/launchd.log" 2>&1 &
L=$!
sleep "${WAIT:-35}"
kill -9 $L $R 2>/dev/null || true
pkill -9 -f "^$T/trustd" 2>/dev/null || true
echo "--- launchd"; grep -E "started|trusteval" "$T/launchd.log" | head -5
echo "--- agent log (requests)"; grep -c "trust_evaluate" "$T/com.apple.trustd.agent.log" | sed 's/^/trust_evaluate in agent log: /'
echo "--- system trustd log (requests)"; grep -c "trust_evaluate" "$T/com.apple.trustd.log" | sed 's/^/trust_evaluate in system log: /'
echo "--- files of the agent (private/<UUID of the user>)"; ls -la /private/var/protected/trustd/private/FFFFEEEE-DDDD-CCCC-BBBB-AAAA$(printf %08X "$U") 2>&1 | head
echo "--- OCSP requests seen: $(grep -c 'Received request' "$T/ocsp.log")"

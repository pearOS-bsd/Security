#!/bin/sh
# The e2e cases on a pearOS VM with trustd as the image has it, run as jobs of OUR OWN launchd of d (the client is a job too, so it gets this launchd's bootstrap port):
# no other launchd is killed or waited for.  trustd and its helper are copied to a folder every user can enter (the job runs as _trustd, which cannot enter /root).
#   sh vm-job.sh OUTDIR RESOURCES PKIDIR REALDIR  > out.txt     (OUTDIR: build.sh + tests/build.sh output; RESOURCES: a Certificates.bundle Resources folder, or none;
#                                                              env: LAUNCHD (default /root/trustd/launchd/launchd), CUSER (default pearuser), WORK (default /var/tmp/trustd-full/run),
#                                                              EXTRAJOBS=more job plists (authd), REAL_ONLY=1, VALID=a valid.sqlite3 to put in the vault, WAIT=seconds for the whole run (default 600), CASES="shell command"
#                                                              instead of the cases of cases.sh, KEEP=1 to leave the vault as it is)
H="$(cd "$(dirname "$0")/../.." && pwd)"; O="$1"; R="$2"; P="$3"; REAL="$4"
L="${LAUNCHD:-/root/trustd/launchd/launchd}"; U="${CUSER:-pearuser}"; W="${WORK:-/var/tmp/trustd-full/run}"; T="$W/bin"
mkdir -p "$T" "$W/jobs"; chmod 755 "$W" "$T"; chmod 777 "$W"
rm -f "$W/client.done" "$W/client.out" "$W/launchd.log"
cp "$O/trustd" "$T/trustd"; chmod 755 "$T/trustd"
[ -x "$O/trustdFileHelper" ] && { cp "$O/trustdFileHelper" "$T/trustdFileHelper"; chmod 755 "$T/trustdFileHelper"; }
cp "$O/tests/trusteval" "$T/trusteval"; chmod 755 "$T/trusteval"
# the system's names: the job of d's mDNSResponder (Network.framework and NSURLSession resolve through com.apple.dnssd.service); MDNS = its program
MDNS="${MDNS:-/root/mdnst/out/mdnsresponder}"
if [ -x "$MDNS" ]; then
	cp "$MDNS" "$T/mdnsresponder"; chmod 755 "$T/mdnsresponder"
	printf '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>Label</key><string>com.apple.mDNSResponder.reloaded</string><key>ProgramArguments</key><array><string>%s</string>%s</array><key>MachServices</key><dict><key>com.apple.dnssd.service</key><true/></dict></dict></plist>\n' "$T/mdnsresponder" "$( [ -z "$MDNS_V" ] || echo "<string>-v</string>" )" > "$W/jobs/com.apple.mDNSResponder.plist"
fi
ENVX="<key>PEAROS_SECLOG</key><string>1</string>"; [ -z "$R" ] || ENVX="$ENVX<key>PEAROS_ANCHORS</key><string>$R/Anchors</string>"
for j in com.apple.trustd com.apple.trustd.agent com.apple.trustdFileHelper; do
	[ -f "$H/launchd/$j.plist" ] || continue
	sed -e "s#<string>/usr/libexec/trustd</string>#<string>$T/trustd</string>#" -e "s#<string>/usr/libexec/trustdFileHelper</string>#<string>$T/trustdFileHelper</string>#" \
	    -e "s#<key>WAIT4DEBUGGER</key>#$ENVX<key>WAIT4DEBUGGER</key>#" \
	    -e "s#<key>Umask</key>#$( [ $j = com.apple.trustd.agent ] && echo "<key>UserName</key><string>$U</string>" )<key>Umask</key>#" "$H/launchd/$j.plist" > "$W/jobs/$j.plist"
done
V=/private/var/protected/trustd
if [ -z "$KEEP" ]; then
	rm -rf $V/valid.sqlite3* $V/.valid_replace* $V/pinningrules.sqlite3* $V/SupplementalsAssets $V/valid-downgrade $V/private/*
	mkdir -p $V; chown 282:282 $V; chmod 755 $V
fi
[ -n "$VALID" ] && { cp "$VALID" $V/valid.sqlite3; chown 282:282 $V/valid.sqlite3; chmod 644 $V/valid.sqlite3; }
sed -i '' '/pki.pearos.example/d' /etc/hosts; echo "10.0.2.2 pki.pearos.example" >> /etc/hosts
cp "$H/tests/e2e/cases.sh" "$W/cases.sh"; chmod 755 "$W/cases.sh"
CMD="${CASES:-sh $W/cases.sh $T/trusteval $P $REAL}"
printf '#!/bin/sh\nfor try in 1 2 3; do WAIT=${WAIT_CASE:-4} REAL_ONLY="%s" %s > %s/cases.txt 2>&1; grep -q -e "-26276" %s/cases.txt || break; done\ntouch %s/client.done\n' "$REAL_ONLY" "$CMD" "$W" "$W" "$W" > "$W/client.sh"; chmod 755 "$W/client.sh"
cat > "$W/jobs/test.client.plist" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Label</key><string>test.client</string><key>UserName</key><string>$U</string><key>RunAtLoad</key><true/>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>$W/client.sh</string></array>
<key>StandardOutPath</key><string>$W/client.out</string><key>StandardErrorPath</key><string>$W/client.out</string></dict></plist>
PL
# another agent's launchd may start while ours runs and take the bootstrap port: when trustd cannot be reached at all (-26276 everywhere) the whole run is repeated
for attempt in 1 2 3 4 5 6 7 8 9 10 11 12; do
	rm -f "$W/client.done" "$W/cases.txt"
	# a launchd that is already running keeps the bootstrap port (observed: a client of ours then asks that one and gets -26276): wait for a quiet moment, never kill one
	i=0; while pgrep -x launchd >/dev/null 2>&1 && [ $i -lt "${QUIET:-900}" ]; do sleep 1; i=$((i+1)); done
	( cd /tmp; exec "$L" "$W/jobs/com.apple.trustd.plist" "$W/jobs/com.apple.trustd.agent.plist" "$W/jobs/com.apple.trustdFileHelper.plist" $( [ -f "$W/jobs/com.apple.mDNSResponder.plist" ] && echo "$W/jobs/com.apple.mDNSResponder.plist" ) $EXTRAJOBS "$W/jobs/test.client.plist" ) > "$W/launchd.log" 2>&1 &
	LP=$!
	i=0; while [ ! -f "$W/client.done" ] && [ $i -lt "${WAIT:-600}" ]; do sleep 1; i=$((i+1)); done
	kill $LP 2>/dev/null; sleep 1; kill -9 $LP 2>/dev/null
	for p in $(pgrep -f "^$T/" 2>/dev/null); do kill -9 $p 2>/dev/null; done	# only the programs of our own folder
	cp "$W/launchd.log" "$W/launchd.last" 2>/dev/null
	head -3 "$W/cases.txt" 2>/dev/null | grep -q -e '-26276' || break	# the first lines tell: trustd was not reached
	echo "attempt $attempt: trustd not reachable, again" >&2; sleep 20
done
cat "$W/cases.txt" 2>/dev/null
[ -f "$W/client.done" ]

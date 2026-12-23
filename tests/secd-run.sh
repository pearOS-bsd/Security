#!/bin/sh
# On the pearOS VM, as root (darwinator loaded, the Mac's dyld cache in place): the secd job under the launchd of d, then one test program (the Mach-O program is a
# client of the Mac's Security.framework).  Jobs: secd's own MachServices, as in Apple's com.apple.secd.plist.
#   sh tests/secd-run.sh LAUNCHD OUTDIR WORKDIR "program args"      (OUTDIR: build.sh + build-secd.sh + tests/build.sh)
set -e
L="$1"; O="$2"; T="$3"; CMD="$4"
mkdir -p "$T/home" "$T/aks"; cd "$T"
ARGS=""; for w in ${SECD_BIN:-$O/secd}; do ARGS="$ARGS<string>$w</string>"; done
cat > "$T/com.apple.secd.plist" <<P
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>com.apple.secd</string><key>RunAtLoad</key><true/>
<key>MachServices</key><dict>
<key>com.apple.securityd.xpc</key><true/>${EXTRA_SVC:+<key>$EXTRA_SVC</key><true/>}<key>com.apple.securityd.general</key><true/><key>com.apple.securityd.sos</key><true/>
<key>com.apple.securityd.ckks</key><true/><key>com.apple.securityd.aps</key><true/><key>com.apple.security.octagon</key><true/>
<key>com.apple.security.escrow-update</key><true/><key>com.apple.security.kcsharing</key><true/></dict>
<key>ProgramArguments</key><array>$ARGS</array>
<key>EnvironmentVariables</key><dict><key>HOME</key><string>$T/home</string><key>AKS_DIR</key><string>$T/aks</string><key>PEAROS_SECLOG</key><string>1</string><key>PEAROS_CRASHBT</key><string>1</string><key>DEBUGSCOPE</key><string>${SECD_DEBUG:-serverxpc}</string></dict>
<key>StandardErrorPath</key><string>$T/secd.log</string><key>StandardOutPath</key><string>$T/secd.log</string>
</dict></plist>
P
rm -f "$T/secd.log"
printf "#!/bin/sh\nsleep ${DELAY:-15}\nexec $CMD\n" > "$T/client.sh"; chmod 755 "$T/client.sh"
"$L" "$T/com.apple.secd.plist" "/bin/sh $T/client.sh" > "$T/launchd.log" 2>&1 &
LP=$!
sleep "${WAIT:-25}"
kill -9 $LP 2>/dev/null || true
pkill -9 -f "^$O/secd" 2>/dev/null || true
grep -v "^launchd:  " "$T/launchd.log" | cut -c1-200 | tail -${LINES_OUT:-15}
[ -f "$T/secd.log" ] && { echo "--- secd.log"; tail -${LINES_OUT:-30} "$T/secd.log" | cut -c1-250; }
true

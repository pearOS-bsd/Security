#!/bin/sh
# On the pearOS VM, as root (darwinator loaded, the Mac's dyld cache in place): a private launchd with the job of the legacy securityd
# (com.apple.SecurityServer, as /System/Library/LaunchDaemons/com.apple.securityd.plist), then one test program in it.
#   sh tests/securityd-run.sh LAUNCHD SECURITYD TESTPROG WORKDIR [args of securityd]       the output of the test is printed, then the log of securityd
# SDARGS="-d -i" runs securityd in debug mode (a RootSession with graphic access and a terminal: the SecurityAgent is tried and the prompt path differs from the Mac's over ssh);
# the default "-i" is the job of the image.  TESTARGS replaces the arguments of the test program.  DYLD_INSERT_LIBRARIES in the environment of this script reaches the jobs
# (tests/sentinel-interpose.dylib when the darwinator of the lab VM has no security.mac.sandbox.sentinel).
# NOTE: darwinator has ONE system bootstrap port: while another launchd of the lab VM is started by someone else, check-ins of this one fail (kr 22); run again.
set -e
L="$1"; SD="$2"; TP="$3"; T="$4"; shift 4
mkdir -p "$T"; cd "$T"; rm -f securityd.log launchd.log
ARGS=""; for a in ${SDARGS:--i}; do ARGS="$ARGS<string>$a</string>"; done
cat > "$T/com.apple.securityd.plist" <<P
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>com.apple.securityd</string>
<key>RunAtLoad</key><true/>
<key>MachServices</key><dict><key>com.apple.SecurityServer</key><dict><key>ResetAtClose</key><true/></dict></dict>
<key>ProgramArguments</key><array><string>$SD</string>$ARGS</array>
<key>EnvironmentVariables</key><dict><key>__CFPREFERENCES_AVOID_DAEMON</key><string>1</string><key>SECURITY_CSP_PAGE_ISOLATE_ALLOCATIONS</key><string>1</string><key>PEAROS_SECLOG</key><string>1</string><key>PEAROS_SECDIAG</key><string>1</string></dict>
<key>StandardErrorPath</key><string>$T/securityd.log</string>
<key>StandardOutPath</key><string>$T/securityd.log</string>
</dict></plist>
P
"$L" "$T/com.apple.securityd.plist" "$TP ${TESTARGS:-$T/test.keychain}" > "$T/launchd.log" 2>&1 &
LP=$!
sleep "${WAIT:-25}"
kill -9 $LP 2>/dev/null || true
pkill -9 -f "^$SD" 2>/dev/null || true
echo "--- launchd"; grep -v "^launchd: \(request\|  \)" "$T/launchd.log" | tail -${LTAIL:-40}
echo "--- securityd.log"; tail -${STAIL:-40} "$T/securityd.log" 2>/dev/null | cut -c1-220
true

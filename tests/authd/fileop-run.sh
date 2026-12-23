#!/bin/sh
# secinitd's file operations with authd behind them: our authd (com.apple.authd) and secinitd (com.apple.secinitd.fileoperations) under a private launchd, then fileop (signed with the entitlement
# com.apple.developer.security.privileged-file-operations) as root (the right is granted: the mode changes) and as a user (Authorization failure -60007, nothing changes).
#   sh tests/authd/fileop-run.sh LAUNCHD AUTHD SECINITD FILEOP WORKDIR [USER]        Needs kern.darwinator.entitlements=1.  Same warning as run.sh: one bootstrap port per system.
set -e
L="$1"; A="$2"; SI="$3"; F="$4"; T="$5"; U="${6:-nobody}"; H="$(cd "$(dirname "$0")/../.." && pwd)"
mkdir -p "$T"; chmod 755 "$T"; cp "$F" "$T/fileop"; chmod 755 "$T/fileop"; cd "$T"; rm -f *.log *.out client.done
[ -f /System/Library/Security/authorization.plist ] || { mkdir -p /System/Library/Security; cp "$H/upstream/apple-Security/OSX/authd/authorization.plist" /System/Library/Security/authorization.plist; }
sh "$H/tests/authd/job.sh" "$A" "$T" > "$T/com.apple.authd.plist"
cat > "$T/com.apple.secinitd.fileoperations.plist" <<P
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>com.apple.secinitd.fileoperations</string>
<key>MachServices</key><dict><key>com.apple.secinitd.fileoperations</key><true/></dict>
<key>ProgramArguments</key><array><string>$SI</string><string>fileoperations</string></array>
<key>StandardErrorPath</key><string>$T/secinitd.log</string>
<key>StandardOutPath</key><string>$T/secinitd.log</string>
</dict></plist>
P
cat > "$T/client.sh" <<C
#!/bin/sh
sleep ${DELAY:-3}
rm -f $T/target; echo data > $T/target; chmod 644 $T/target
echo "--- root: mode before: \$(stat -f %Lp $T/target)" > $T/root.out
$T/fileop $T/target 640 >> $T/root.out 2>&1
echo "mode after: \$(stat -f %Lp $T/target)" >> $T/root.out
echo "--- root, right set to allow: mode before: \$(stat -f %Lp $T/target)" > $T/root2.out
$T/fileop $T/target 640 allow >> $T/root2.out 2>&1
echo "mode after: \$(stat -f %Lp $T/target)" >> $T/root2.out
rm -f $T/target; echo data > $T/target; chmod 644 $T/target; chown $U $T/target
echo "--- user $U: mode before: \$(stat -f %Lp $T/target)" > $T/user.out
su -m $U -c "$T/fileop $T/target 600" >> $T/user.out 2>&1
echo "mode after: \$(stat -f %Lp $T/target)" >> $T/user.out
touch $T/client.done
C
chmod 755 "$T/client.sh"
"$L" "$T/com.apple.authd.plist" "$T/com.apple.secinitd.fileoperations.plist" "$T/client.sh" > "$T/launchd.log" 2>&1 &
LP=$!
i=0; while [ ! -f "$T/client.done" ] && [ $i -lt ${WAIT:-60} ]; do sleep 1; i=$((i+1)); done
kill -9 $LP 2>/dev/null || true
pkill -9 -f "^$A" 2>/dev/null || true; pkill -9 -f "^$SI" 2>/dev/null || true
cat "$T/root.out" "$T/user.out" "$T/root2.out"
echo "--- secinitd.log"; tail -${STAIL:-10} "$T/secinitd.log" 2>/dev/null | cut -c1-200
true

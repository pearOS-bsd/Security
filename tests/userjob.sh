#!/bin/sh
# A job with UserName (a name or a number) must get the messages of its Mach service: sh tests/userjob.sh LAUNCHD PORTRECV [USER]
# (root, on the pearOS VM; the test folder is under /var/tmp so that the user can reach it).  Before the fix of d/launchd, UserName 501 (no account) gave
# check_in kr 1 and the daemon never received anything.
LD="$1"; P="$2"; U="$3"; T=/var/tmp/userjob; mkdir -p $T; chmod 755 $T; cp "$P" $T/portrecv
if [ -n "$U" ]; then user="<key>UserName</key><string>$U</string>"; else user=""; fi
cat > $T/j.plist <<P
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Label</key><string>test.recv</string>$user
<key>RunAtLoad</key><true/>
<key>MachServices</key><dict><key>test.recv</key><true/></dict>
<key>ProgramArguments</key><array><string>$T/portrecv</string><string>serve</string><string>test.recv</string></array>
<key>StandardErrorPath</key><string>$T/j.log</string><key>StandardOutPath</key><string>$T/j.log</string>
</dict></plist>
P
chmod 644 $T/j.plist; rm -f $T/j.log
"$LD" $T/j.plist "$T/portrecv send test.recv" > $T/l.log 2>&1 &
L=$!; sleep 9; kill -9 $L; pkill -9 -f "^$T/portrecv"
echo "--- launchd"; cat $T/l.log | head; echo "--- job"; cat $T/j.log

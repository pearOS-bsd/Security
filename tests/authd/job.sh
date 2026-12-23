#!/bin/sh
# the launchd job of authd for the tests (the image uses launchd/com.apple.authd.plist):  sh job.sh AUTHD WORKDIR
cat <<P
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>com.apple.authd</string>
<key>MachServices</key><dict><key>com.apple.authd</key><true/></dict>
<key>XPCService</key><dict><key>ServiceType</key><string>System</string></dict>
<key>ProgramArguments</key><array><string>$1</string></array>
<key>EnvironmentVariables</key><dict><key>PEAROS_SECLOG</key><string>1</string></dict>
<key>StandardErrorPath</key><string>$2/authd.log</string>
<key>StandardOutPath</key><string>$2/authd.log</string>
</dict></plist>
P

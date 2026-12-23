#!/bin/sh
# sh install.sh OUTDIR [ROOT]: what build.sh made, at the Mac's paths under ROOT (default /).  The jobs go to pearOS' job folder.
set -e
H="$(cd "$(dirname "$0")" && pwd)"; O="${1:?build output}"; R="${2:-}"
mkdir -p "$R/usr/libexec/pearos/jobs" "$R/System/Library/Security"
install -m 755 "$O/trustd" "$R/usr/libexec/trustd"
rm -rf "$R/System/Library/Security/Certificates.bundle"; cp -R "$O/Certificates.bundle" "$R/System/Library/Security/"
install -m 644 "$H"/launchd/*.plist "$R/usr/libexec/pearos/jobs/"
# secd (build-secd.sh), when it was built: the keychain daemon and its job
if [ -x "$O/secd" ]; then install -m 755 "$O/secd" "$R/usr/libexec/secd"; else rm -f "$R/usr/libexec/pearos/jobs/com.apple.secd.plist"; fi

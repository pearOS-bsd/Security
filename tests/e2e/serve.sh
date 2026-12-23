#!/bin/sh
# The network side of the e2e cases, on the Linux host (OpenSSL 3; macOS has LibreSSL, whose `ocsp` does not decode the GET request), as root for port 80; the VMs reach it as 10.0.2.2: OCSP responder for the intermediate (OCSP_PORT, default 80) and the AIA server (WWW_PORT, default 8080). Prints the pids.
#   sh serve.sh PKIDIR      stop with: kill $(cat PKIDIR/serve.pids)
D="${1:?pki dir}"; cd "$D" || exit 1
( cd int && exec openssl ocsp -index index.txt -CA int.pem -rsigner int.pem -rkey int.key -port ${OCSP_PORT:-80} -ndays 1 ) > ocsp.log 2>&1 &
P1=$!
( cd www && exec python3 -m http.server ${WWW_PORT:-8080} --bind 0.0.0.0 ) > www.log 2>&1 &
P2=$!
echo "$P1 $P2" > serve.pids; sleep 1; cat serve.pids

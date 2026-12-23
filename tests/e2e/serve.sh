#!/bin/sh
# The network side of the e2e cases, on the machine that runs cases.sh: OCSP responder for the intermediate (8888) and the AIA server (8889). Prints the pids.
#   sh serve.sh PKIDIR      stop with: kill $(cat PKIDIR/serve.pids)
D="${1:?pki dir}"; cd "$D" || exit 1
( cd int && exec openssl ocsp -index index.txt -CA int.pem -rsigner int.pem -rkey int.key -port 8888 -ndays 1 ) > ocsp.log 2>&1 &
P1=$!
( cd www && exec python3 -m http.server 8889 --bind 127.0.0.1 ) > www.log 2>&1 &
P2=$!
echo "$P1 $P2" > serve.pids; sleep 1; cat serve.pids

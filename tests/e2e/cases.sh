#!/bin/sh
# The e2e trust cases: run tests/trusteval (SecTrustEvaluateWithError through the system Security.framework) against the PKI of pki.sh and print "case: line".
# Same script on macOS (Apple's trustd) and on pearOS (our trustd): the two outputs are compared.
#   sh cases.sh TRUSTEVAL PKIDIR [REALDIR]      (a responder on 8888 and the AIA server on 8889 must be up for the network cases: serve.sh)
#   REALDIR: leaf.der and int.der of a public site (real.sh), evaluated against the system roots
T="$1"; P="$2"; R="$3"; W="${WAIT:-2}"
run() { c="$1"; shift; "$T" "$@" 2>&1 | grep -E '^(evaluate|error)' | sed "s/^/$c: /"; }
cd "$P"
run valid        -a root.der -h good.pearos.example -w$W good.der int.der
run expired      -a root.der -h good.pearos.example expired.der int.der
run hostname     -a root.der -h wrong.pearos.example good.der int.der
run untrusted    -h good.pearos.example good.der int.der
run untrusted2   -h other.pearos.example other-leaf.der
run basic-x509   -a root.der good.der int.der
run aia          -a root.der -h good.pearos.example -f good.der
run ocsp-good    -a root.der -h good.pearos.example -R good.der int.der
run ocsp-revoked -a root.der -h good.pearos.example -R revoked.der int.der
[ -n "$R" ] && [ -f "$R/leaf.der" ] && {
	run real-chain   -h "$(cat "$R/host")" "$R/leaf.der" "$R/int.der"
	run real-chain-x509 "$R/leaf.der" "$R/int.der"
	run real-ocsp    -h "$(cat "$R/host")" -R "$R/leaf.der" "$R/int.der"
}
true

#!/bin/sh
# The e2e trust cases: run tests/trusteval (SecTrustEvaluateWithError through the system Security.framework) against the PKI of pki.sh and print "case: line".
# Same script on macOS (Apple's trustd) and on pearOS (our trustd): the two outputs are compared.
#   sh cases.sh TRUSTEVAL PKIDIR [REALDIR]      (the OCSP responder and the AIA server must be up for the network cases: serve.sh; the name pki.pearos.example must be in /etc/hosts)
#   REAL_ONLY=1: only the public sites.   REALDIR: one folder per public site (real.sh), evaluated against the system roots
T="$1"; P="$2"; R="$3"; W="${WAIT:-2}"
run() { c="$1"; shift; "$T" "$@" 2>&1 | grep -E '^(evaluate|error|result)' | sed "s/^/$c: /"; }
cd "$P"
# the first fetch of a name can be slower than the client's patience (macOS): one warm-up, not compared
for w in 1 2; do "$T" -a root.der -f good.der >/dev/null 2>&1; done
if [ -z "$REAL_ONLY" ]; then
	run valid        -a root.der -h good.pearos.example -w$W good.der int.der
	run expired      -a root.der -h good.pearos.example expired.der int.der
	run hostname     -a root.der -h wrong.pearos.example good.der int.der
	run untrusted    -h good.pearos.example good.der int.der
	run untrusted2   -h other.pearos.example other-leaf.der
	run basic-x509   -a root.der good.der int.der
	run aia          -a root.der -h good.pearos.example -f good.der
	run aia-x509     -a root.der -f good.der
	run ocsp-good    -a root.der -R good.der int.der
	run ocsp-revoked -a root.der -R revoked.der int.der
	# pinning (CertificatePinning.plist, pinningrules.sqlite3): a host the pinning list knows, with a chain the list does not allow
	run pin-mmcs     -a root.der -h gateway.icloud.com -v pin.der int.der
	run pin-apple    -a root.der -h www.apple.com -v pin2.der int.der
	run pin-control  -a root.der -h good.pearos.example -v good.der int.der
fi
# public sites (real.sh): the chain as the server sent it with the SSL policy, the leaf alone with the network (AIA), and with a required OCSP answer
[ -n "$R" ] && for d in "$R"/*/; do
	h="$(basename "$d")"; n="$(echo "$h" | tr . -)"; i=""; [ -f "$d/int.der" ] && i="$d/int.der"
	run "real-$n-ssl"  -h "$h" "$d/leaf.der" $i
	run "real-$n-aia"  -h "$h" -f "$d/leaf.der"
	run "real-$n-ocsp" -R "$d/leaf.der" $i
	run "real-$n-ev"   -h "$h" -R -v "$d/leaf.der" $i
done
true

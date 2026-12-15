#!/bin/sh
# Apple's trustd against the same cases (macOS): build tests/trusteval.c with the system frameworks, make the test PKI, serve it with `openssl ocsp`, run
# the good and the revoked certificate, print "case: line" for the lines compared with expected.txt.   sh mac.sh [WORKDIR]
set -e
H="$(cd "$(dirname "$0")" && pwd)"; W="${1:-$(mktemp -d)}"; mkdir -p "$W"; cd "$W"
clang -O1 -o trusteval "$H/../trusteval.c" -framework CoreFoundation -framework Security
sh "$H/pki.sh" "$W/pki" >/dev/null
( cd pki && exec openssl ocsp -index index.txt -CA ca.pem -rsigner ca.pem -rkey ca.key -port 8888 -ndays 1 ) >ocsp.log 2>&1 &
R=$!
sleep 2
for c in good revoked; do
	./trusteval -a pki/ca.der -R pki/$c.der 2>&1 | grep -E '^(evaluate|error)' | sed "s/^/$c: /" || true
done | tee out.txt
kill $R 2>/dev/null || true
# not compared (macOS 26 refuses an SSL policy here with -67635 "pinning requirements"; pearOS' trustd has no pinning yet): the SSL policy with the host name
./trusteval -h test.pearos.example -a pki/ca.der pki/good.der 2>&1 | grep -E '^(evaluate|error)' | sed "s/^/ssl-info: /" || true
# the same with other forms of the responder URL (information: which one does Apple's trustd fetch from?)
for u in http://localhost:8888 http://localhost.localdomain:8888; do
	sh "$H/pki.sh" "$W/pki2" "$u" >/dev/null
	( cd pki2 && exec openssl ocsp -index index.txt -CA ca.pem -rsigner ca.pem -rkey ca.key -port 8889 -ndays 1 ) >ocsp2.log 2>&1 &
	R2=$!; sleep 1
	sed -i.bak 's/8888/8889/' pki2/ca.cnf 2>/dev/null || true
	./trusteval -a pki2/ca.der -R pki2/revoked.der 2>&1 | grep -E '^(evaluate|error)' | sed "s|^|info[$u]: |" || true
	echo "info[$u]: responder requests: $(grep -c 'Received request' ocsp2.log)"
	kill $R2 2>/dev/null || true
done
echo "--- trustd log of the last minutes (why no OCSP request?)"; sudo log show --last 2m --info --debug --predicate 'process == "trustd"' 2>/dev/null | grep -i -E "8888|ocsp|revocation|loopback|local" | grep -v -i "nw_\|Volatiliz" | cut -c1-300 | head -40 || true
echo "--- responder log"; head -5 ocsp.log; sw_vers 2>/dev/null | head -3; openssl version
grep -c "Received request" ocsp.log | sed 's/^/ocsp requests: /'
diff "$H/expected.txt" out.txt && echo "SAME as expected.txt"

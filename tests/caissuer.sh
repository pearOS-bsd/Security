#!/bin/sh
# CA issuer (AIA) fetch: the leaf is sent alone, its intermediate is only at an http URL in the caIssuers entry; the anchor is the root.
#   sh tests/caissuer.sh LAUNCHD OUTDIR TESTDIR        (root, on the pearOS VM, like tests/revocation/vm.sh)
# Expected: with the server up   "evaluate: TRUSTED, result 4, chain 3" and one GET /int.cer;
#           with it down          "evaluate: not trusted, result 5 (or 6), chain 1"  (no parent: the chain stops at the leaf).
set -e
H="$(cd "$(dirname "$0")" && pwd)"; L="$1"; O="$2"; T="$3"
mkdir -p "$T/pki" "$T/www"; cp "$O/tests/trusteval" "$T/te"; cd "$T/pki"; rm -f *.pem *.der *.key *.csr *.srl *.cnf
openssl req -x509 -newkey rsa:2048 -nodes -keyout root.key -out root.pem -days 3650 -subj "/CN=pearOS AIA test root" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout int.key -out int.csr -subj "/CN=pearOS AIA test intermediate" 2>/dev/null
printf "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\nsubjectKeyIdentifier=hash\n" > int.ext
openssl x509 -req -in int.csr -CA root.pem -CAkey root.key -CAcreateserial -days 365 -extfile int.ext -out int.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=aia.pearos.example" 2>/dev/null
printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:aia.pearos.example\nauthorityInfoAccess=caIssuers;URI:http://127.0.0.1:8889/int.cer\n" > leaf.ext
openssl x509 -req -in leaf.csr -CA int.pem -CAkey int.key -CAcreateserial -days 90 -extfile leaf.ext -out leaf.pem 2>/dev/null
for n in root int leaf; do openssl x509 -in $n.pem -outform der -out $n.der; done
cp int.der "$T/www/int.cer"
cd "$T"
for c in up down; do
	R=""
	[ $c = up ] && { ( cd www && exec python3 -m http.server 8889 --bind 127.0.0.1 ) > "$T/http-$c.log" 2>&1 & R=$!; sleep 2; }
	for try in 1 2 3; do
		WAIT=${WAIT:-30} sh "$H/run.sh" "$L" "$O" "$T" "$T/te -a pki/root.der -f -w12 pki/leaf.der" 2>&1 | grep -E '^(evaluate|error)' | sed "s/^/$c: /" > "$T/case.txt" || true
		grep -q -e "-26276" "$T/case.txt" || break
	done
	cat "$T/case.txt"; echo "$c: requests for int.cer: $(grep -c 'GET /int.cer' "$T/http-$c.log" 2>/dev/null || true)"
	[ -n "$R" ] && kill $R 2>/dev/null || true
done

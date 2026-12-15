#!/bin/sh
# pearOS' trustd against the same cases, on the pearOS VM as root (darwinator, the Mac's cache, a private launchd):
#   sh vm.sh LAUNCHD OUTDIR TESTDIR        (OUTDIR = build.sh + tests/build.sh output; TESTDIR = a work folder)
set -e
H="$(cd "$(dirname "$0")" && pwd)"; L="$1"; O="$2"; T="$3"
mkdir -p "$T"; cp "$O/tests/trusteval" "$T/te"; sh "$H/pki.sh" "$T/pki" >/dev/null
: > "$T/out.txt"
for c in good revoked; do
	( cd "$T/pki" && exec openssl ocsp -index index.txt -CA ca.pem -rsigner ca.pem -rkey ca.key -port 8888 -ndays 1 ) >"$T/ocsp-$c.log" 2>&1 &
	R=$!
	sleep 1
	for try in 1 2 3; do	# -26276 = trustd did not answer: a loaded VM starts it slowly; ask again from the start
		WAIT=${WAIT:-35} sh "$H/../run.sh" "$L" "$O" "$T" "$T/te -h test.pearos.example -a pki/ca.der -R12 pki/$c.der" 2>&1 | grep -E '^(evaluate|error)' | sed "s/^/$c: /" > "$T/case.txt" || true
		grep -q -e "-26276" "$T/case.txt" || break
	done
	cat "$T/case.txt" >> "$T/out.txt"
	echo "$c: OCSP requests seen by the responder: $(grep -c 'Received request' "$T/ocsp-$c.log")"
	kill $R 2>/dev/null || true
	pkill -9 -f "openssl ocsp" 2>/dev/null || true
done
cat "$T/out.txt"
sh "$H/check.sh" "$T/out.txt"

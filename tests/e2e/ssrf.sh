#!/bin/sh
# SSRF cases of the AIA fetch (macOS 26.7.2 skips such destinations: "skipping SSRF-denied destination for CAIssuerDelegate (buckets 0x..)"; src/trustd/ssrf.c has the rules).
# PKIDIR from ssrf-pki.sh (made on the host: macOS has LibreSSL).  A web server on this machine (the name is this machine's own address), trusteval -f with the leaf alone.  Root.  RUNAS="sudo -u alex" on the Mac: the system trustd of a root client does not fetch there (observed), a user client does.
#   sh ssrf.sh TRUSTEVAL PKIDIR        prints "case: evaluate line ; requests N" (the same on the Mac and on pearOS: expected-ssrf.txt)
T="$1"; P="$2"; cd "$P" || exit 1
sed -i '' '/pki.pearos.example/d' /etc/hosts; echo "10.0.2.15 pki.pearos.example" >> /etc/hosts
for d in */; do
	n=${d%/}; port=$(cat "$n/port")
	( cd "$n/www" && exec python3 -m http.server $port --bind 0.0.0.0 ) > "$n/www.log" 2>&1 &
	S=$!; sleep 2
	l=$(cd "$n" && $RUNAS "$T" -a root.der -f good.der 2>&1 | grep -E "^evaluate")
	echo "$n: $l ; requests: $(grep -c 'GET /int' "$n/www.log")"
	kill $S 2>/dev/null; wait $S 2>/dev/null; sleep 1
done

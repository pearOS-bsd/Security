#!/bin/sh
# A real chain for the system-roots cases: leaf and the intermediate of a public site, as DER, taken from the site itself.  sh real.sh DIR [host]
D="${1:?dir}"; H="${2:-www.apple.com}"; mkdir -p "$D"; cd "$D"; rm -f chain*.pem *.der
echo "$H" > host
openssl s_client -connect "$H:443" -servername "$H" -showcerts </dev/null 2>/dev/null | awk '/BEGIN CERT/{n++} n{print > "chain" n ".pem"} /END CERT/{}'
openssl x509 -in chain1.pem -outform der -out leaf.der; openssl x509 -in chain2.pem -outform der -out int.der
openssl x509 -in chain1.pem -noout -subject -issuer -enddate

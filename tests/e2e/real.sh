#!/bin/sh
# Real chains for the system-roots cases: for each host DIR/<host>/ gets leaf.der and int.der (the next certificate, if the server sends one),
# taken from the site itself (the Linux host has the network).   sh real.sh DIR host...
D="${1:?dir}"; shift; mkdir -p "$D"
for H in "$@"; do
	mkdir -p "$D/$H"; ( cd "$D/$H" && rm -f chain*.pem *.der
	openssl s_client -connect "$H:443" -servername "$H" -showcerts </dev/null 2>/dev/null | awk '/BEGIN CERT/{n++} n{print > "chain" n ".pem"}'
	[ -f chain1.pem ] || { echo "$H: no certificate"; exit 0; }
	openssl x509 -in chain1.pem -outform der -out leaf.der
	[ -f chain2.pem ] && openssl x509 -in chain2.pem -outform der -out int.der
	echo "$H: $(ls chain*.pem | wc -l) certificates, $(openssl x509 -in chain1.pem -noout -issuer -enddate | tr '\n' ' ')" )
done

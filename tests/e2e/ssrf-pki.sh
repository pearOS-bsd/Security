#!/bin/sh
# On the Linux host: one test PKI per SSRF case (the URL of the CA issuers entry differs).  sh ssrf-pki.sh DIR      (the VMs are 10.0.2.15 in QEMU's user network; names: pki.pearos.example = that address)
D="${1:?dir}"; H="$(cd "$(dirname "$0")" && pwd)"; rm -rf "$D"; mkdir -p "$D"
while IFS='|' read -r n u port; do
	T=$(date +%s)$$; AIA_URL=$(echo "$u" | sed "s#int.cer#int-$T.cer#") sh "$H/pki.sh" "$D/$n" >/dev/null 2>&1; echo "$port" > "$D/$n/port"
done <<L
literal-rfc1918-80|http://10.0.2.15/int.cer|80
name-8889|http://pki.pearos.example:8889/int.cer|8889
name-80|http://pki.pearos.example/int.cer|80
name-8080|http://pki.pearos.example:8080/int.cer|8080
literal-loopback-80|http://127.0.0.1/int.cer|80
name-81|http://pki.pearos.example:81/int.cer|81
L
ls "$D"

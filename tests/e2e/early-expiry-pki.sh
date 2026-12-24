#!/bin/sh
# A private CA whose certificate expires in 30 days (of 400: trustd's early anchor expiry would move the check 60 days ahead) and a server leaf under it.
#   sh early-expiry-pki.sh DIR     -> DIR/soon-root.der, DIR/soon-leaf.der (host soon.pearos.example)
set -e
D="${1:?directory}"; mkdir -p "$D" && cd "$D" && rm -rf newcerts index.txt* serial* && mkdir newcerts && : > index.txt && echo 01 > serial
at() { date -u -d "$1" +%Y%m%d%H%M%SZ; }
cat > ca.cnf <<C
[ca]
default_ca=d
[d]
dir=.
database=index.txt
new_certs_dir=newcerts
serial=serial
default_md=sha256
policy=p
unique_subject=no
[p]
commonName=supplied
[root]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
[leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:soon.pearos.example
C
openssl req -newkey rsa:2048 -nodes -keyout root.key -out root.csr -subj "/CN=pearOS early expiry root" 2>/dev/null
openssl ca -batch -config ca.cnf -selfsign -keyfile root.key -in root.csr -out root.pem -startdate "$(at '370 days ago')" -enddate "$(at '30 days')" -extensions root -notext 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=soon.pearos.example" 2>/dev/null
openssl ca -batch -config ca.cnf -cert root.pem -keyfile root.key -in leaf.csr -out leaf.pem -startdate "$(at '10 days ago')" -enddate "$(at '20 days')" -extensions leaf -notext 2>/dev/null
openssl x509 -in root.pem -outform der -out soon-root.der; openssl x509 -in leaf.pem -outform der -out soon-leaf.der

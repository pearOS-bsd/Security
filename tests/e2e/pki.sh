#!/bin/sh
# The test PKI of the end-to-end trust cases (host with openssl; the DER files are copied to the Mac and to the pearOS VM so both evaluate the same bytes):
#   root.der  int.der  good.der  expired.der  revoked.der  (all under root -> int; leaves for good.pearos.example; AIA and OCSP URLs: see below)
#   other-root.der other-leaf.der   (a second root that no one trusts)
#   www/<aia-file>   (what the AIA server serves; the name is new on every run: macOS caches failed and good issuer fetches by URL),  int/ = the CA database `openssl ocsp` serves from
#   [AIA_URL=... OCSP_URL=...] sh pki.sh DIR     the URLs go into the leaves; default: the name pki.pearos.example (/etc/hosts of the VM: 10.0.2.2 = the host that runs serve.sh), AIA on port 8080, OCSP on port 80 (the two ports Apple's trustd does not call a bad port)
set -e
D="${1:?directory}"; AIA_URL="${AIA_URL:-http://pki.pearos.example:8080/int-$(date +%s)-$$.cer}"; INT="${AIA_URL##*/}"; OCSP_URL="${OCSP_URL:-http://pki.pearos.example}"; mkdir -p "$D" && cd "$D" && rm -rf index.txt* serial* *.pem *.der *.csr *.key *.srl newcerts www int *.cnf *.ext
mkdir -p newcerts www int
cat > ca.cnf <<C
[req]
distinguished_name=dn
prompt=no
[dn]
CN=pearOS e2e root
[ca]
default_ca=CA_default
[CA_default]
dir=.
database=index.txt
new_certs_dir=newcerts
serial=serial
default_md=sha256
policy=pol
unique_subject=no
copy_extensions=none
[pol]
commonName=supplied
[v3_root]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[v3_int]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[v3_leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:good.pearos.example
authorityInfoAccess=OCSP;URI:$OCSP_URL,caIssuers;URI:$AIA_URL
C
: > index.txt; echo 1001 > serial
# root (self-signed), intermediate (signed by the root; the root's own database is index.txt)
openssl req -x509 -newkey rsa:2048 -nodes -keyout root.key -out root.pem -days 3650 -config ca.cnf -extensions v3_root 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout int.key -out int.csr -subj "/CN=pearOS e2e intermediate" 2>/dev/null
openssl ca -batch -config ca.cnf -cert root.pem -keyfile root.key -in int.csr -out int.pem -days 1825 -extensions v3_int -notext 2>/dev/null
# the intermediate signs the leaves, with its own database (the OCSP responder serves it)
cp ca.cnf int.cnf; rm -rf index.txt* serial newcerts; mkdir newcerts; : > index.txt; echo 2001 > serial
leaf() {	# name subject-CN san extra-args
	openssl req -newkey rsa:2048 -nodes -keyout $1.key -out $1.csr -subj "/CN=$2" 2>/dev/null
	sed "s/DNS:good.pearos.example/DNS:$3/" ca.cnf > $1.cnf
	openssl ca -batch -config $1.cnf -cert int.pem -keyfile int.key -in $1.csr -out $1.pem -extensions v3_leaf -notext $4 2>/dev/null
}
leaf good good.pearos.example good.pearos.example "-days 90"
leaf revoked revoked.pearos.example good.pearos.example "-days 90"
leaf pin gateway.icloud.com gateway.icloud.com "-days 90"
leaf pin2 www.apple.com www.apple.com "-days 90"
leaf expired expired.pearos.example good.pearos.example "-startdate 20240101000000Z -enddate 20240201000000Z"
openssl ca -batch -config int.cnf -cert int.pem -keyfile int.key -revoke newcerts/2002.pem -crl_reason keyCompromise 2>/dev/null
cp index.txt newcerts/../int/index.txt; cp int.pem int.key int/
# a root nobody trusts
openssl req -x509 -newkey rsa:2048 -nodes -keyout other-root.key -out other-root.pem -days 3650 -subj "/CN=pearOS e2e untrusted root" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout other-leaf.key -out other-leaf.csr -subj "/CN=other.pearos.example" 2>/dev/null
printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:other.pearos.example\n" > other.ext
openssl x509 -req -in other-leaf.csr -CA other-root.pem -CAkey other-root.key -CAcreateserial -days 90 -extfile other.ext -out other-leaf.pem 2>/dev/null
for n in root int good expired revoked pin pin2 other-root other-leaf; do openssl x509 -in $n.pem -outform der -out $n.der; done
cp int.der "www/$INT"; echo "$INT" > aia-file
openssl x509 -in good.pem -noout -serial -enddate | tr '\n' ' '; echo; cat int/index.txt

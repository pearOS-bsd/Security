#!/bin/sh
# A test PKI for the revocation tests: a CA, a good and a revoked leaf (serials 1001 and 1002) with an OCSP responder in the AIA, and the CA database
# that `openssl ocsp` serves.   sh pki.sh DIR [OCSP-URL]   ->  DIR/ca.der good.der revoked.der (+ keys, index.txt, ca.pem)
set -e
D="${1:?directory}"; URL="${2:-http://127.0.0.1:8888}"
mkdir -p "$D" && cd "$D" && rm -rf index.txt* serial* crlnumber *.pem *.der *.csr *.key newcerts
mkdir newcerts; : > index.txt; echo 1001 > serial
cat > ca.cnf <<C
[req]
distinguished_name=dn
prompt=no
[dn]
CN=pearOS revocation test CA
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
[v3_ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[v3_leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:test.pearos.example
authorityInfoAccess=OCSP;URI:$URL
C
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 3650 -config ca.cnf -extensions v3_ca 2>/dev/null
for n in good revoked; do
	openssl req -newkey rsa:2048 -nodes -keyout $n.key -out $n.csr -subj "/CN=test.pearos.example" 2>/dev/null
	openssl ca -batch -config ca.cnf -cert ca.pem -keyfile ca.key -in $n.csr -out $n.pem -days 365 -extensions v3_leaf -notext 2>/dev/null
done
openssl ca -batch -config ca.cnf -cert ca.pem -keyfile ca.key -revoke newcerts/1002.pem -crl_reason keyCompromise 2>/dev/null
for n in ca good revoked; do openssl x509 -in $n.pem -outform der -out $n.der; done
echo "serials: good $(openssl x509 -in good.pem -noout -serial) revoked $(openssl x509 -in revoked.pem -noout -serial)"
cat index.txt

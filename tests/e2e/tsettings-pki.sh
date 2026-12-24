#!/bin/sh
# A private CA and one server certificate for tsettings-cases.sh:  sh tsettings-pki.sh DIR
mkdir -p "$1" && cd "$1" || exit 1
openssl req -x509 -newkey rsa:2048 -nodes -days 800 -keyout root.key -out root.pem -subj "/CN=pearOS trust settings test CA" -addext "basicConstraints=critical,CA:true" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=leaf.pearos.example" 2>/dev/null
printf 'subjectAltName=DNS:leaf.pearos.example\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:false\n' > ext
openssl x509 -req -in leaf.csr -CA root.pem -CAkey root.key -CAcreateserial -days 300 -extfile ext -out leaf.pem 2>/dev/null
for n in root leaf; do openssl x509 -in $n.pem -outform der -out $n.der; done

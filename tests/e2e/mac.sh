#!/bin/sh
# The e2e cases on macOS (Apple's trustd): sh mac.sh WORKDIR PKIDIR [REALDIR]  > out.txt   (on the Mac; the PKI and real chain are copied from the host, openssl and python3 needed)
# run as the user (a root client does not get the network fetches there, observed).  Needs: pki.pearos.example in /etc/hosts = 10.0.2.2 (the host that runs serve.sh); make it with sudo before
H="$(cd "$(dirname "$0")" && pwd)"; W="$1"; P="$2"; R="$3"
mkdir -p "$W"; clang -O1 -o "$W/trusteval" "$H/../trusteval.c" -framework CoreFoundation -framework Security 2>&2 || exit 1
WAIT=${WAIT:-3} sh "$H/cases.sh" "$W/trusteval" "$P" "$R"
true

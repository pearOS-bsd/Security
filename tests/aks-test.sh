#!/bin/sh
# Unit test of src/secd/aks.c with the host's libcrypto (FreeBSD VM): sh tests/aks-test.sh
H="$(cd "$(dirname "$0")/.." && pwd)"; O="${1:-/tmp/aks-test-$$}"; mkdir -p "$O"
cc -DAKS_OPENSSL -I"$H/compat" -Wall -Wno-unused-function -o "$O/t1" "$H/tests/aks-test.c" "$H/src/secd/aks.c" -lcrypto -lpthread 2>&1 | head -30
cc -DAKS_OPENSSL -I"$H/compat" -o "$O/t2" "$H/tests/aks-test2.c" "$H/src/secd/aks.c" -lcrypto -lpthread 2>&1 | head
"$O/t1" && "$O/t2"

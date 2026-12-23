#!/bin/sh
# The kernel service's code in a user program (FreeBSD or Linux with libcrypto), then the bag it made is opened by the user-space key store (src/secd/aks.c with AKS_OPENSSL):
#   sh tests/akshost.sh [DARWINATOR_CHECKOUT]
H="$(cd "$(dirname "$0")/.." && pwd)"; D="${1:-$H/../darwinator}"; O="${TMPDIR:-/tmp}/akshost-$$"; mkdir -p "$O"
sed 's/#include "darwinator.h"/#include <darwinator.h>/' "$D/src/applekeystore.c" > "$O/applekeystore.c"
cc -DAKS_HOST -DAKS_UID_FILE='"/tmp/aksh/uid.key"' -DAKS_DEVICE_FILE='"/tmp/aksh/device.kb"' -I"$H/tests/akshost" -I"$O" -Wall -Wno-unused-function -Wno-deprecated-declarations -o "$O/akshost" "$H/tests/akshost.c" -lcrypto 2>&1 | head -20 || exit 1
"$O/akshost" || exit 1
# the user-space key store opens the bag of the kernel service: same format, same device key derivation (uid.key)
cat > "$O/x.c" <<'X'
#include "libaks.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int c, char **v) { FILE *f = fopen(v[1], "rb"); static unsigned char b[65536]; int n = (int)fread(b, 1, sizeof b, f); keybag_handle_t h; int r = aks_load_bag(b, n, &h); if (r) { printf("load %x\n", r); return 1; }
	r = aks_unlock_bag(h, v[2], (int)strlen(v[2])); printf("unlock %s: %x\n", v[2], r); if (r) return 1; unsigned char k[32], w[40], u[32]; memset(k, 7, 32); int ws = 40, us = 32; keyclass_t co;
	r = aks_wrap_key(k, 32, 6, h, w, &ws, &co); printf("wrap %x\n", r); return r; }
X
AKS_DIR=/tmp/aksh cc -DAKS_OPENSSL -I"$H/compat" -o "$O/x" "$O/x.c" "$H/src/secd/aks.c" -lcrypto -lpthread 2>&1 | head -5
AKS_DIR=/tmp/aksh "$O/x" /tmp/aksh/bag.kb hunter2 && AKS_DIR=/tmp/aksh "$O/x" /tmp/aksh/bag2.kb new && echo "akshost: the user-space key store opens the kernel service's bags"

#!/bin/sh
# Host unit test of src/securityd/keybag.c over libaks (the user space key store src/secd/aks.c with the host's libcrypto in place of the kernel service).
#   sh tests/keybag-test.sh   (Linux or FreeBSD, cc and OpenSSL headers needed)
set -e
H="$(cd "$(dirname "$0")/.." && pwd)"; T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/inc/bsm" "$T/inc/mach" "$T/inc/uuid" "$T/db" "$T/home" "$T/aks"
cat > "$T/inc/bsm/audit.h" <<'E'
#include <stdint.h>
typedef int32_t au_asid_t;
typedef struct { unsigned int val[8]; } audit_token_t;
E
printf '#include <stdint.h>\n#include <stdbool.h>\n' > "$T/inc/mach/message.h"
# the Mac's uuid type, the same one compat/libaks.h gives with AKS_OPENSSL
printf '#pragma once\ntypedef unsigned char uuid_t[16];\nvoid uuid_unparse_upper(const uuid_t, char *);\n' > "$T/inc/uuid/uuid.h"
# getpwuid is the test's own: the user's home is a temporary folder
cc -Wall -Wextra -Wno-unused-parameter -Wno-unused-function -D_GNU_SOURCE -DAKS_OPENSSL -DKB_DIR="\"$T/db\"" -DTEST_HOME="\"$T/home\"" -Dgetpwuid=test_getpwuid \
	-I"$T/inc" -I"$H/compat" -I"$H/upstream/apple-Security/securityd/src" -include sys/types.h -include stdint.h \
	"$H/src/securityd/keybag.c" "$H/src/secd/aks.c" "$H/tests/keybag-test.c" -o "$T/kbt" -lcrypto -lpthread
AKS_DIR="$T/aks" "$T/kbt" > "$T/out" || { cat "$T/out"; exit 1; }
cat "$T/out"
grep -q "^all passed" "$T/out"
# the files: the user's bag only for its owner, and the secret is not in it
f="$T/home/Library/Keychains/00000000-0000-0000-0000-000000000000/user.kb"
[ "$(stat -c %a "$f" 2>/dev/null || stat -f %Lp "$f")" = 600 ]
! grep -q "newsecret" "$f"
echo "files ok"

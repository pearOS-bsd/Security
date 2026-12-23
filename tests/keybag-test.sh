#!/bin/sh
# Host unit test of src/securityd/keybag.c (OpenSSL).  sh tests/keybag-test.sh   (Linux or FreeBSD, cc and OpenSSL headers needed)
set -e
H="$(cd "$(dirname "$0")/.." && pwd)"; T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/inc/bsm" "$T/inc/mach" "$T/inc/AppleKeyStore" "$T/db"
cat > "$T/inc/bsm/audit.h" <<'E'
#include <stdint.h>
typedef int32_t au_asid_t;
typedef struct { unsigned int val[8]; } audit_token_t;
E
printf '#include <stdint.h>\n#include <stdbool.h>\n' > "$T/inc/mach/message.h"
printf '#include <stdint.h>\ntypedef int32_t keyclass_t;\n' > "$T/inc/AppleKeyStore/libaks.h"
for sd in "$H/upstream/apple-Security/securityd/src"; do :; done
cc -Wall -Wextra -Wno-unused-parameter -DKB_OPENSSL -DKB_DIR="\"$T/db\"" -I"$T/inc" -I"$H/upstream/apple-Security/securityd/src" -include sys/types.h \
	"$H/src/securityd/keybag.c" "$H/tests/keybag-test.c" -o "$T/kbt" -lcrypto -lpthread
"$T/kbt" | tee "$T/out"
grep -q "^all passed" "$T/out"
# the files: root-only mode, and the secret is not in the bag
f=$(ls "$T"/db/user-501.kb); [ "$(stat -c %a "$f" 2>/dev/null || stat -f %Lp "$f")" = 600 ]
! grep -q "new" "$f"
echo "files ok"

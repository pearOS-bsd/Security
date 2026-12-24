#!/bin/sh
# authtest (Mach-O) on FreeBSD, after ../../build.sh:  sh tests/authd/build.sh OUTDIR
set -e
H="$(cd "$(dirname "$0")/../.." && pwd)"; O="${1:?the output of build.sh}"; W="${SDK_WORK:-/root/oss}"; S="$H/upstream/apple-Security"
RES=$(ls -d /usr/local/llvm*/lib/clang/*/include 2>/dev/null | tail -1); LD=$(ls /usr/local/llvm*/bin/ld64.lld | tail -1)
mkdir -p "$O/tests"
for t in authtest fileop authcred; do
	clang --target=x86_64-apple-macosx14.0 -D__DARWIN_ONLY_UNIX_CONFORMANCE=1 -nostdinc -isystem "$RES" -isystem "$W/sdk/usr/include" -include "$H/compat/prelude.h" -Wno-everything -Werror=implicit-function-declaration -fblocks -O1 \
		-I"$H/compat" -I"$O/hdr" -I"$S/header_symlinks/macOS" -I"$S/header_symlinks" -I"$S/base" -c "$H/tests/authd/$t.c" -o "$O/tests/$t.o"
	"$LD" -arch x86_64 -platform_version macos 14.0 14.0 -undefined dynamic_lookup -o "$O/tests/$t" "$O/tests/$t.o" -L"$H/darwin-tbd" -lSystem "$O/fw/CoreFoundation.tbd" "$O/fw/Security.tbd"
done
clang --target=x86_64-apple-macosx14.0 -nostdinc -isystem "$RES" -isystem "$W/sdk/usr/include" -Wno-everything -O1 -c "$H/tests/authd/pamtest.c" -o "$O/tests/pamtest.o"
printf -- "--- !tapi-tbd\ntbd-version:     4\ntargets:         [ x86_64-macos ]\ninstall-name:    '/usr/lib/libpam.2.dylib'\ncurrent-version: 1\nexports:\n  - targets:         [ x86_64-macos ]\n    symbols:         [ _openpam_nullconv, _pam_start, _pam_set_item, _pam_authenticate, _pam_acct_mgmt, _pam_end ]\n...\n" > "$O/tests/libpam.tbd"
"$LD" -arch x86_64 -platform_version macos 14.0 14.0 -undefined dynamic_lookup -o "$O/tests/pamtest" "$O/tests/pamtest.o" -L"$H/darwin-tbd" -lSystem "$O/tests/libpam.tbd"
echo "built $O/tests/{authtest,fileop,authcred,pamtest}"

#!/bin/sh
# sh framework/fetch-sources.sh [W] DYLD    The trees that framework/build.sh needs next to dyld's tools/sdk tree (W, default /root/oss): libc++ 21 headers with
# the configuration that dyld/tools/sdk/build-dyld.sh writes for them, and the Apple projects of securityd/fetch-sources.sh.  DYLD = a checkout of pearOS-bsd/dyld.
set -e
H="$(cd "$(dirname "$0")/.." && pwd)"; W="${1:-/root/oss}"; D="${2:?checkout of pearOS-bsd/dyld}"
L="$W/llvm-libcxx"; C="$W/libcxx-cfg"
if [ ! -d "$L/libcxx" ]; then
	git clone -q --depth 1 --filter=blob:none --sparse --branch llvmorg-21.1.8 https://github.com/llvm/llvm-project "$L"
	git -C "$L" sparse-checkout set libcxx/include libcxx/vendor libcxxabi/include libunwind/include
fi
mkdir -p "$C"
sed -n '/^cat > \$C\/__config_site/,/^S$/p' "$D/tools/sdk/build-dyld.sh" | sed '1d;$d' > "$C/__config_site"
[ -s "$C/__config_site" ] || { echo "no __config_site in build-dyld.sh"; exit 1; }
cp "$L/libcxx/vendor/llvm/default_assertion_handler.in" "$C/__assertion_handler"
sh "$H/securityd/fetch-sources.sh" "$W"

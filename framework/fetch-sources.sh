#!/bin/sh
# sh framework/fetch-sources.sh [W]    The trees that framework/build.sh needs next to dyld's tools/sdk tree (W, default /root/oss): libc++ 21 headers with
# their configuration, and the Apple projects of securityd/fetch-sources.sh.
set -e
H="$(cd "$(dirname "$0")/.." && pwd)"; W="${1:-/root/oss}"
L="$W/llvm-libcxx"; C="$W/libcxx-cfg"
if [ ! -d "$L/libcxx" ]; then
	git clone -q --depth 1 --filter=blob:none --sparse --branch llvmorg-21.1.8 https://github.com/llvm/llvm-project "$L"
	git -C "$L" sparse-checkout set libcxx/include libcxx/vendor libcxxabi/include libunwind/include
fi
mkdir -p "$C"
cp "$H/framework/compat/libcxx/__config_site" "$C/__config_site"	# as pearOS-bsd/dyld tools/sdk/build-dyld.sh writes it
cp "$L/libcxx/vendor/llvm/default_assertion_handler.in" "$C/__assertion_handler"
sh "$H/securityd/fetch-sources.sh" "$W"

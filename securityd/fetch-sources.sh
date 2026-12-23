#!/bin/sh
# sh securityd/fetch-sources.sh [W]    The open source trees that securityd/build.sh needs next to dyld's tool/sdk tree (W, default /root/oss = SDK_WORK): the ones that
# dyld's fetch-sources.sh does not bring.  Only the missing ones are fetched (shallow clones of apple-oss-distributions; llvm's libcxx for the C++ headers).
W="${1:-${SDK_WORK:-/root/oss}}"; rc=0
for n in Libinfo Libnotify IOStorageFamily cctools launchd; do
	[ -d "$W/$n" ] && [ -n "$(ls -A "$W/$n" 2>/dev/null)" ] || git clone -q --depth 1 "https://github.com/apple-oss-distributions/$n" "$W/$n" || rc=1
done
if [ ! -d "$W/llvm-libcxx/libcxx" ]; then
	T=$(mktemp -d) && git clone -q --depth 1 https://github.com/llvm/llvm-project "$T/llvm" && mkdir -p "$W/llvm-libcxx" && cp -R "$T/llvm/libcxx" "$T/llvm/libcxxabi" "$W/llvm-libcxx/" || rc=1
	rm -rf "$T"
fi
exit $rc

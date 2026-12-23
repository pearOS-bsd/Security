#!/bin/sh
# sh securityd/fetch-sources.sh [W]    The open source trees that securityd/build.sh needs next to dyld's tool/sdk tree (W, default /root/oss = SDK_WORK): the ones that
# dyld's fetch-sources.sh does not bring.  Only the missing ones are fetched (shallow clones of apple-oss-distributions; the C++ headers: dyld/tools/sdk/libcxx-headers.sh).
W="${1:-${SDK_WORK:-/root/oss}}"; rc=0
for n in Libinfo Libnotify IOStorageFamily cctools launchd; do
	[ -d "$W/$n" ] && [ -n "$(ls -A "$W/$n" 2>/dev/null)" ] || git clone -q --depth 1 "https://github.com/apple-oss-distributions/$n" "$W/$n" || rc=1
done
# libc++ headers (LLVM, a fixed release) and their __config_site: dyld's script makes both (dyld checked out next to this repository; DYLD= another place)
sh "${DYLD:-$(dirname "$0")/../../dyld}/tools/sdk/libcxx-headers.sh" "$W" || rc=1
exit $rc

#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Compare a run of libs_test with the Mac's: the lines that tell one machine from another are left out.
#   sh libs/test/run.sh OUTPUT
F="$(cd "$(dirname "$0")" && pwd)"
same() { grep -v -E '^(ProductVersion|BuildVersion|ProductName|ProductType|SerialNumber|UniqueDeviceID) |^objc\[|^status ' "$1"; }
same "$F/libs.macos26.txt" > "${1:?}.mac"
same "$1" > "$1.ours"
diff "$1.mac" "$1.ours" && echo "libs_test: the same as macOS 26.7.2 ($(wc -l < "$1.mac" | tr -d ' ') lines)"

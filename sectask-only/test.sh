#!/bin/sh
# sh test.sh WORKDIR (on a Mac): the two calls of sectask.c against Apple's
set -e
H="$(cd "$(dirname "$0")" && pwd)"; W="$1"; mkdir -p "$W"
clang -w "$H/test.c" -framework CoreFoundation -framework Security -o "$W/apple"
clang -w "$H/test.c" "$H/sectask.c" -framework CoreFoundation -o "$W/ours"
printf '<plist version="1.0"><dict><key>com.pearos.test.bool</key><true/><key>com.pearos.test.array</key><array><string>ustar</string><string>zip</string></array></dict></plist>\n' > "$W/ent.plist"
for p in apple ours; do codesign -s - -f --entitlements "$W/ent.plist" "$W/$p"; "$W/$p" > "$W/$p.txt"; done
cat "$W/ours.txt"; diff "$W/apple.txt" "$W/ours.txt"; echo IDENTICAL

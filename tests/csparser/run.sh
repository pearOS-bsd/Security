#!/bin/sh
# sh run.sh CSPARSER.BUNDLE [OUTDIR]   on a Mac (the command line tools are enough): Apple's csparser.bundle against ours, entry by entry, on corpus.txt; then the
# Security.framework calls (Apple's bundle: nothing on a Mac can put another one in the sealed system), the reference for pearOS (run-pearos: docs in README.md).
set -e
H="$(cd "$(dirname "$0")" && pwd)"; B="${1:?our csparser.bundle}"; O="${2:-/tmp/csp-out}"; mkdir -p "$O"
A=/System/Library/Frameworks/Security.framework/Versions/A/PlugIns/csparser.bundle
printf 'a certificate file of the csparser test (only its SHA-1 is used)\n' > /tmp/cspcert
[ -x "$O/cspdiff" ] || clang++ -arch x86_64 -std=c++17 -O1 -Wno-deprecated-declarations -o "$O/cspdiff" "$H/cspdiff.cpp" -framework Security -framework CoreFoundation
# our copy is signed ad hoc where the system asks for a signature
rm -rf "$O/ours.bundle"; cp -R "$B" "$O/ours.bundle"; codesign -f -s - "$O/ours.bundle" 2>/dev/null || true
"$O/cspdiff" plugin "$A/Contents/MacOS/csparser" "$H/corpus.txt" > "$O/plugin-apple.txt"
"$O/cspdiff" plugin "$O/ours.bundle/Contents/MacOS/csparser" "$H/corpus.txt" > "$O/plugin-ours.txt"
"$O/cspdiff" api "$H/corpus.txt" > "$O/api-apple.txt"
rm -f /tmp/cspcert
n=$(wc -l < "$H/corpus.txt" | tr -d ' ')
echo "corpus: $n strings, plugin results: $(grep -c '^  ' "$O/plugin-apple.txt")"
if cmp -s "$O/plugin-apple.txt" "$O/plugin-ours.txt"; then echo "PASS: our csparser.bundle answers as Apple's"; else echo "FAIL: differences"; diff "$O/plugin-apple.txt" "$O/plugin-ours.txt" | head -40; exit 1; fi

#!/bin/sh
# The parser and lexer we compile are the ones ANTLR 2.7.7 (public domain, upstream antlr.jar) makes from requirements.grammar: generate them again and compare.
# Apple's update_requirement_syntax adds [[clang::no_destroy]] to the static tables; trailing blanks differ.  Needs java.
set -e
H="$(cd "$(dirname "$0")/../.." && pwd)"; CS="$H/upstream/apple-Security/OSX/libsecurity_codesigning"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
(cd "$T" && java -cp "$CS/antlr2/antlr.jar" antlr.Tool -o . "$CS/requirements.grammar" >/dev/null)
n() { sed 's/\[\[clang::no_destroy\]\] //; s/[[:space:]]*$//' "$1"; }
for f in RequirementLexer.cpp RequirementLexer.hpp RequirementParser.cpp RequirementParser.hpp RequirementParserTokenTypes.hpp; do
	n "$T/$f" > "$T/new"; n "$CS/lib/$f" > "$T/old"
	cmp -s "$T/new" "$T/old" || { echo "FAIL $f is not what the grammar gives"; diff "$T/old" "$T/new" | head; exit 1; }
done
echo "PASS generated parser = requirements.grammar"

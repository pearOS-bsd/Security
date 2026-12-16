#!/bin/sh
# Compares a result file ("case: line", from mac.sh or from the pearOS VM) with expected.txt.   sh check.sh out.txt
H="$(cd "$(dirname "$0")" && pwd)"; diff "$H/expected.txt" "$1" && echo "SAME as expected.txt"

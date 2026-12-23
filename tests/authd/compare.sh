#!/bin/sh
# authtest on the Mac VM and on a pearOS VM, side by side:  sh tests/authd/compare.sh MACOUT PEAROUT   (the two outputs of authtest)
diff -u "$1" "$2" && echo "identical"

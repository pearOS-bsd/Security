#!/bin/sh
# on a pearOS VM, from the folder that holds repo/ (this repository) and out/ (framework/build.sh): SecKey cases, each framework verifying and
# decrypting what the other made.  Links only the parts of the framework that the program needs (OSX/sec, utilities, libDER).
cd /root/secfw && rm -rf keys && mkdir -p keys/sig
OBJS_RE="/o/(OSX_sec_|OSX_utilities_|upstream_|framework_|src_|sectask|gen_)" TEST=sfkey PREPARE=1 T_FLAGS= sh repo/framework/test/run.sh out 2>&1 | grep -v "^exports of" | head
T=out/test
/usr/local/llvm2*/bin/llvm-nm -u $T/PearSecurity | /root/sec/out/tests/symcheck 2>&1 | tail -12
$T/sfkey-mac gen > keys/keys.txt || { cat keys/keys.txt; exit 1; }
$T/sfkey-ours gen > keys/ours.txt; echo "ours gen: $? $(cut -c1-12 keys/ours.txt | tr '\n' ' ')"
$T/sfkey-mac use keys/keys.txt keys/sig mac ours > /dev/null
$T/sfkey-ours use keys/keys.txt keys/sig ours mac > keys/ours.out; echo "ours: $?"
$T/sfkey-mac use keys/keys.txt keys/sig mac ours > keys/mac.out; echo "mac: $?"
diff keys/mac.out keys/ours.out && echo "identical: $(wc -l < keys/mac.out) lines"
grep -E "verifies|decrypts|round|block|error" keys/ours.out

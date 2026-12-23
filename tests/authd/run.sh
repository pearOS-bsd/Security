#!/bin/sh
# On the pearOS VM, as root (darwinator loaded, the Mac's dyld cache in place): a private launchd with the job of authd (com.apple.authd, the XPC service of Security.framework: one instance, root),
# then authtest as root and as a user.
#   [PROG=authtest ARGS=...] sh tests/authd/run.sh LAUNCHD OUTDIR WORKDIR [USER]   (PROG: another program of OUTDIR/tests, with ARGS, e.g. PROG=authcred ARGS='alex pear')        OUTDIR: build.sh + build-authd.sh + tests/authd/build.sh
# NOTE: darwinator has ONE system bootstrap port: never run this while another launchd of the lab VM is running.  Needs kern.darwinator.entitlements=1 (restore your value afterwards).
set -e
L="$1"; O="$2"; T="$3"; U="${4:-nobody}"; H="$(cd "$(dirname "$0")/../.." && pwd)"
mkdir -p "$T"; chmod 755 "$T"; P="${PROG:-authtest}"; cp "$O/tests/$P" "$T/$P"; chmod 755 "$T/$P"; cd "$T"; rm -f authd.log launchd.log root.out user.out
[ -f /System/Library/Security/authorization.plist ] || { mkdir -p /System/Library/Security; cp "$H/upstream/apple-Security/OSX/authd/authorization.plist" /System/Library/Security/authorization.plist; }
sh "$H/tests/authd/job.sh" "$O/authd" "$T" > "$T/com.apple.authd.plist"
cat > "$T/client.sh" <<C
#!/bin/sh
sleep ${DELAY:-3}
$T/$P $ARGS > $T/root.out 2>&1
su -m $U -c "$T/$P $ARGS" > $T/user.out 2>&1
touch $T/client.done
C
chmod 755 "$T/client.sh"; rm -f "$T/client.done"
"$L" "$T/com.apple.authd.plist" "$T/client.sh" > "$T/launchd.log" 2>&1 &
LP=$!
i=0; while [ ! -f "$T/client.done" ] && [ $i -lt ${WAIT:-60} ]; do sleep 1; i=$((i+1)); done
kill -9 $LP 2>/dev/null || true
pkill -9 -f "^$O/authd" 2>/dev/null || true
echo "--- root"; cat "$T/root.out"; echo "--- user ($U)"; cat "$T/user.out"
echo "--- authd.log"; tail -${STAIL:-40} "$T/authd.log" 2>/dev/null | cut -c1-220
true

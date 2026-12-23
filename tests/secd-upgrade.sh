#!/bin/sh
# On the pearOS VM as root (needs build-secd.sh output with V12=1 as secd12 and the normal secd in /home/secdfull/bin, user secdfull): an item made by a schema 12.12 secd is read by the 13.0 secd, tversion 13|0, tlkshare.tlkOwnershipProof exists.
# upgrade test on the VM: an item made by a 12.12 secd (same key store), read by the 13.0 secd
cd /root/secd-full; export JOBS=com.apple.secd
run() { SUBST="s|/usr/libexec/secd|/home/secdfull/bin/$1|" sh Security/tests/jobs-run.sh /root/secd-full/launchd/launchd /root/secd-full/isoroot secdfull /home/secdfull/w "/home/secdfull/bin/kcycle-e $2" 2>&1 | sed -n 2,3p; }
rm -rf /home/secdfull/Library/Keychains; sysctl kern.darwinator.entitlements=1 >/dev/null
for i in 1 2 3 4 5 6; do r=$(run secd12 -a | head -1); echo "$r" | grep -q 25291 || break; sleep 5; done; echo "secd12 add: $r"
sqlite3 /home/secdfull/Library/Keychains/D896*/keychain-2.db "select * from tversion"
for i in 1 2 3 4 5 6; do r=$(run secd -c | head -2 | tr '\n' ' '); echo "$r" | grep -q 25291 || break; sleep 5; done; echo "secd13 copy: $r"
sqlite3 /home/secdfull/Library/Keychains/D896*/keychain-2.db "select * from tversion; select count(*) from pragma_table_info('tlkshare') where name='tlkOwnershipProof'"
sysctl kern.darwinator.entitlements=0 >/dev/null
